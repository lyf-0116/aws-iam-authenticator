// Package ec2provider implements EC2 instance detail lookup for the aws-iam-authenticator.
package ec2provider

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	smithymiddleware "github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/sirupsen/logrus"
	"sigs.k8s.io/aws-iam-authenticator/pkg"
	"sigs.k8s.io/aws-iam-authenticator/pkg/httputil"
	"sigs.k8s.io/aws-iam-authenticator/pkg/metrics"
)

const (
	// max limit of k8s nodes support
	maxChannelSize = 8000
	// max number of in flight non batched ec2:DescribeInstances request to flow
	maxAllowedInflightRequest = 5
	// default wait interval for the ec2 instance id request which is already in flight
	defaultWaitInterval = 50 * time.Millisecond
	// Making sure the single instance calls waits max till 5 seconds 100* (50 * time.Millisecond)
	totalIterationForWaitInterval = 100
	// Maximum number of instances with which ec2:DescribeInstances call will be made
	maxInstancesBatchSize = 100
	// Maximum time in Milliseconds to wait for a new batch call this also depends on if the instance size has
	// already become 100 then it will not respect this limit
	maxWaitIntervalForBatch = 200

	// instanceProfileRoleCacheTTL bounds how long the roles attached to an
	// instance profile are cached. Role-to-profile associations change rarely,
	// so this keeps IAM GetInstanceProfile traffic low while still converging
	// after an instance profile is reconfigured.
	instanceProfileRoleCacheTTL = 10 * time.Minute

	// Headers for STS request for source ARN
	headerSourceArn = "x-amz-source-arn"
	// Headers for STS request for source account
	headerSourceAccount = "x-amz-source-account"
)

// EC2API defines the interface for EC2 client operations
type EC2API interface {
	DescribeInstances(ctx context.Context, params *ec2.DescribeInstancesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
}

// IAMAPI defines the interface for the IAM client operations used to resolve
// the roles attached to an EC2 instance profile.
type IAMAPI interface {
	GetInstanceProfile(ctx context.Context, params *iam.GetInstanceProfileInput, optFns ...func(*iam.Options)) (*iam.GetInstanceProfileOutput, error)
}

// EC2InstanceDetails holds the EC2 attributes of an instance that are relevant
// for node identity verification.
type EC2InstanceDetails struct {
	// InstanceID is the EC2 instance ID (e.g. "i-0123456789abcdef0").
	InstanceID string
	// PrivateDNSName is the private DNS name of the instance.
	PrivateDNSName string
	// InstanceProfileARN is the ARN of the IAM instance profile attached to the
	// instance, or empty when the instance has no attached instance profile.
	InstanceProfileARN string
}

// NodeIdentityError indicates that an EC2 node identity could not be verified.
// Mismatch is true when the caller was proven not to originate from the claimed
// instance, and false when the verification could not complete due to an
// infrastructure error (for example a failed AWS API call).
type NodeIdentityError struct {
	Mismatch bool
	Message  string
}

func (e NodeIdentityError) Error() string {
	return e.Message
}

// EC2Provider looks up EC2 instance details by instance ID.
type EC2Provider interface {
	// VerifyInstanceIdentity resolves the EC2 instance identified by id and
	// verifies that the caller assumed one of the IAM roles attached to the
	// instance's instance profile. It returns the verified instance details.
	VerifyInstanceIdentity(ctx context.Context, id, callerRoleARN string) (*EC2InstanceDetails, error)
	StartEc2DescribeBatchProcessing(ctx context.Context)
}

type ec2InstanceCache struct {
	cache map[string]EC2InstanceDetails
	lock  sync.RWMutex
}

type ec2Requests struct {
	set  map[string]bool
	lock sync.RWMutex
}

type ec2ProviderImpl struct {
	ec2                EC2API
	iam                IAMAPI
	instanceCache      *ec2InstanceCache
	ec2Requests        *ec2Requests
	instanceIDsChannel chan string
	region             string
	// instanceProfileRoleTTL is how long the roles resolved for an instance
	// profile are reused before re-querying IAM.
	instanceProfileRoleTTL time.Duration
	instanceProfileRoles   map[string]instanceProfileRolesEntry
	instanceProfileLock    sync.RWMutex
}

type instanceProfileRolesEntry struct {
	roleARNs []string
	expires  time.Time
}

func ec2ErrorResponseCode(err error) string {
	var respErr *smithyhttp.ResponseError
	if errors.As(err, &respErr) {
		if code := respErr.HTTPStatusCode(); code != 0 {
			return fmt.Sprint(code)
		}
	}
	return ""
}

func ec2SuccessResponseCode(metadata smithymiddleware.Metadata) string {
	if raw, ok := middleware.GetRawResponse(metadata).(*smithyhttp.Response); ok {
		return fmt.Sprint(raw.StatusCode)
	}
	return "200"
}

// New creates and starts a new EC2Provider that resolves instance IDs to private DNS names.
func New(ctx context.Context, roleARN, sourceARN, region string, qps int, burst int) EC2Provider {
	instanceCache := &ec2InstanceCache{
		cache: make(map[string]EC2InstanceDetails),
		lock:  sync.RWMutex{},
	}
	ec2Requests := &ec2Requests{
		set:  make(map[string]bool),
		lock: sync.RWMutex{},
	}
	cfg := newAWSConfig(ctx, roleARN, sourceARN, region, qps, burst)
	return &ec2ProviderImpl{
		ec2:                    ec2.NewFromConfig(cfg),
		iam:                    iam.NewFromConfig(cfg),
		instanceCache:          instanceCache,
		ec2Requests:            ec2Requests,
		instanceIDsChannel:     make(chan string, maxChannelSize),
		region:                 region,
		instanceProfileRoleTTL: instanceProfileRoleCacheTTL,
		instanceProfileRoles:   make(map[string]instanceProfileRolesEntry),
	}
}

func newAWSConfig(ctx context.Context, roleARN, sourceARN, region string, qps int, burst int) aws.Config {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		logrus.Fatalf("Failed to load AWS config: %v", err)
	}
	cfg.APIOptions = append(cfg.APIOptions,
		middleware.AddUserAgentKeyValue("aws-iam-authenticator", pkg.Version),
	)
	if cfg.Region == "" {
		cfg.Region = region
	}

	if roleARN != "" {
		logrus.WithFields(logrus.Fields{
			"roleARN": roleARN,
		}).Infof("Using assumed role for EC2 API")

		rateLimitedClient, err := httputil.NewRateLimitedClient(qps, burst)

		if err != nil {
			logrus.Errorf("Getting error = %s while creating rate limited client ", err)
		}

		stsCfg := cfg
		stsCfg.HTTPClient = rateLimitedClient

		stsClient := sts.NewFromConfig(*applySTSRequestHeaders(&stsCfg, sourceARN))
		ap := stscreds.NewAssumeRoleProvider(stsClient, roleARN, func(o *stscreds.AssumeRoleOptions) {
			o.Duration = time.Duration(60) * time.Minute
		})

		cfg.Credentials = aws.NewCredentialsCache(ap)
	}

	return cfg
}

func (p *ec2ProviderImpl) setInstanceCache(details EC2InstanceDetails) {
	p.instanceCache.lock.Lock()
	defer p.instanceCache.lock.Unlock()
	p.instanceCache.cache[details.InstanceID] = details
}

func (p *ec2ProviderImpl) setRequestInFlightForInstanceID(id string) {
	p.ec2Requests.lock.Lock()
	defer p.ec2Requests.lock.Unlock()
	p.ec2Requests.set[id] = true
}

func (p *ec2ProviderImpl) unsetRequestInFlightForInstanceID(id string) {
	p.ec2Requests.lock.Lock()
	defer p.ec2Requests.lock.Unlock()
	delete(p.ec2Requests.set, id)
}

func (p *ec2ProviderImpl) getRequestInFlightForInstanceID(id string) bool {
	p.ec2Requests.lock.RLock()
	defer p.ec2Requests.lock.RUnlock()
	_, ok := p.ec2Requests.set[id]
	return ok
}

func (p *ec2ProviderImpl) getRequestInFlightSize() int {
	p.ec2Requests.lock.RLock()
	defer p.ec2Requests.lock.RUnlock()
	length := len(p.ec2Requests.set)
	return length
}

// getInstanceCache looks up the cached details for an instance.
func (p *ec2ProviderImpl) getInstanceCache(id string) (EC2InstanceDetails, error) {
	p.instanceCache.lock.RLock()
	defer p.instanceCache.lock.RUnlock()
	details, ok := p.instanceCache.cache[id]
	if ok {
		return details, nil
	}
	return EC2InstanceDetails{}, errors.New("instance id not found")
}

// getInstanceDetails resolves the EC2 instance details, using the cache and the
// batched DescribeInstances queue when the instance is not cached.
func (p *ec2ProviderImpl) getInstanceDetails(ctx context.Context, id string) (EC2InstanceDetails, error) {
	details, err := p.getInstanceCache(id)
	if err == nil {
		return details, nil
	}
	logrus.Debugf("Missed the cache for the InstanceId = %s Verifying if its already in requestQueue ", id)
	// check if the request for instanceID already in queue.
	if p.getRequestInFlightForInstanceID(id) {
		logrus.Debugf("Found the InstanceId:= %s request In Queue waiting in 5 seconds loop ", id)
		for i := 0; i < totalIterationForWaitInterval; i++ {
			time.Sleep(defaultWaitInterval)
			details, err := p.getInstanceCache(id)
			if err == nil {
				return details, nil
			}
		}
		return EC2InstanceDetails{}, fmt.Errorf("failed to find node %s in instance cache returning from loop", id)
	}
	logrus.Debugf("Missed the requestQueue cache for the InstanceId = %s", id)
	p.setRequestInFlightForInstanceID(id)
	requestQueueLength := p.getRequestInFlightSize()
	// The code verifies if the requestQuqueMap size is greater than max request in flight with rate
	// limiting then writes to the channel where we are making batch ec2:DescribeInstances API call.
	if requestQueueLength > maxAllowedInflightRequest {
		logrus.Debugf("Writing to buffered channel for instance Id %s ", id)
		p.instanceIDsChannel <- id
		return p.getInstanceDetails(ctx, id)
	}

	logrus.Infof("Calling ec2:DescribeInstances for the InstanceId = %s ", id)
	metrics.Get().EC2DescribeInstanceCallCount.Inc()
	// Look up instance from EC2 API
	output, err := p.ec2.DescribeInstances(ctx, &ec2.DescribeInstancesInput{
		InstanceIds: []string{id},
	})
	if err != nil {
		if code := ec2ErrorResponseCode(err); code != "" {
			metrics.Get().EC2Responses.WithLabelValues(code, p.region).Inc()
		} else {
			metrics.Get().EC2ConnectionFailure.WithLabelValues(p.region).Inc()
		}
		p.unsetRequestInFlightForInstanceID(id)
		return EC2InstanceDetails{}, fmt.Errorf("failed querying instance details from EC2 API for node %s: %s ", id, err.Error())
	}
	metrics.Get().EC2Responses.WithLabelValues(ec2SuccessResponseCode(output.ResultMetadata), p.region).Inc()
	details, err = instanceDetailsFromOutput(output, id)
	if err != nil {
		p.unsetRequestInFlightForInstanceID(id)
		return EC2InstanceDetails{}, err
	}
	p.setInstanceCache(details)
	p.unsetRequestInFlightForInstanceID(id)
	return details, nil
}

// VerifyInstanceIdentity resolves the EC2 instance identified by id and proves
// that the caller assumed one of the roles attached to the instance's IAM
// instance profile. A session name that merely looks like an instance ID is no
// longer trusted on its own: the resolved instance must carry the same role
// that the caller authenticated with.
func (p *ec2ProviderImpl) VerifyInstanceIdentity(ctx context.Context, id, callerRoleARN string) (*EC2InstanceDetails, error) {
	details, err := p.getInstanceDetails(ctx, id)
	if err != nil {
		return nil, err
	}
	if details.InstanceProfileARN == "" {
		return nil, NodeIdentityError{Mismatch: true, Message: fmt.Sprintf("instance %s has no attached IAM instance profile, cannot bind caller role %s to it", id, callerRoleARN)}
	}

	roleARNs, err := p.getRolesForInstanceProfile(ctx, details.InstanceProfileARN)
	if err != nil {
		return nil, NodeIdentityError{Mismatch: false, Message: fmt.Sprintf("failed to resolve roles of instance profile %s attached to instance %s: %v", details.InstanceProfileARN, id, err)}
	}
	if !slices.Contains(roleARNs, callerRoleARN) {
		return nil, NodeIdentityError{Mismatch: true, Message: fmt.Sprintf("caller role %s is not attached to the instance profile %s of instance %s; the role session name %s cannot be trusted as the caller's instance ID", callerRoleARN, details.InstanceProfileARN, id, id)}
	}
	if details.PrivateDNSName == "" {
		return nil, NodeIdentityError{Mismatch: false, Message: fmt.Sprintf("verified instance %s has an empty private DNS name", id)}
	}
	return &details, nil
}

// instanceDetailsFromOutput extracts the details of the instance with the given
// ID from a DescribeInstances response.
func instanceDetailsFromOutput(output *ec2.DescribeInstancesOutput, id string) (EC2InstanceDetails, error) {
	for _, reservation := range output.Reservations {
		for _, instance := range reservation.Instances {
			if aws.ToString(instance.InstanceId) != id {
				continue
			}
			details := EC2InstanceDetails{
				InstanceID:     aws.ToString(instance.InstanceId),
				PrivateDNSName: aws.ToString(instance.PrivateDnsName),
			}
			if instance.IamInstanceProfile != nil {
				details.InstanceProfileARN = aws.ToString(instance.IamInstanceProfile.Arn)
			}
			return details, nil
		}
	}
	return EC2InstanceDetails{}, fmt.Errorf("failed to find node %s ", id)
}

// getRolesForInstanceProfile returns the ARNs of the IAM roles attached to the
// given instance profile, caching the result for instanceProfileRoleTTL.
func (p *ec2ProviderImpl) getRolesForInstanceProfile(ctx context.Context, profileARN string) ([]string, error) {
	p.instanceProfileLock.RLock()
	entry, ok := p.instanceProfileRoles[profileARN]
	p.instanceProfileLock.RUnlock()
	if ok && time.Now().Before(entry.expires) {
		return entry.roleARNs, nil
	}

	profileName, err := instanceProfileNameFromARN(profileARN)
	if err != nil {
		return nil, err
	}
	output, err := p.iam.GetInstanceProfile(ctx, &iam.GetInstanceProfileInput{
		InstanceProfileName: aws.String(profileName),
	})
	if err != nil {
		return nil, fmt.Errorf("iam:GetInstanceProfile for %s failed: %w", profileARN, err)
	}
	if output.InstanceProfile == nil {
		return nil, fmt.Errorf("iam:GetInstanceProfile for %s returned an empty instance profile", profileARN)
	}
	// IAM is a global service and GetInstanceProfile takes only the profile
	// name. In a cross-account setup the lookup can resolve a same-named
	// profile in another account, so require the returned ARN to be exactly
	// the one EC2 reported on the instance.
	if aws.ToString(output.InstanceProfile.Arn) != profileARN {
		return nil, fmt.Errorf("iam:GetInstanceProfile resolved ARN %q which does not match the instance profile %q attached to the instance", aws.ToString(output.InstanceProfile.Arn), profileARN)
	}

	roleARNs := roleARNsFromInstanceProfile(output.InstanceProfile.Roles)
	if len(roleARNs) == 0 {
		return nil, fmt.Errorf("instance profile %s has no attached roles", profileARN)
	}
	p.instanceProfileLock.Lock()
	p.instanceProfileRoles[profileARN] = instanceProfileRolesEntry{
		roleARNs: roleARNs,
		expires:  time.Now().Add(p.instanceProfileRoleTTL),
	}
	p.instanceProfileLock.Unlock()
	return roleARNs, nil
}

func roleARNsFromInstanceProfile(roles []iamtypes.Role) []string {
	roleARNs := make([]string, 0, len(roles))
	for _, role := range roles {
		if arn := aws.ToString(role.Arn); arn != "" {
			roleARNs = append(roleARNs, arn)
		}
	}
	return roleARNs
}

// instanceProfileNameFromARN extracts the instance profile name from an ARN
// shaped like arn:partition:iam::account:instance-profile/name-with-path.
func instanceProfileNameFromARN(profileARN string) (string, error) {
	parsed, err := arn.Parse(profileARN)
	if err != nil {
		return "", fmt.Errorf("invalid instance profile ARN %q: %w", profileARN, err)
	}
	const resourcePrefix = "instance-profile/"
	if !strings.HasPrefix(parsed.Resource, resourcePrefix) {
		return "", fmt.Errorf("invalid instance profile ARN %q: unexpected resource %q", profileARN, parsed.Resource)
	}
	name := strings.TrimPrefix(parsed.Resource, resourcePrefix)
	if name == "" {
		return "", fmt.Errorf("invalid instance profile ARN %q: empty profile name", profileARN)
	}
	return name, nil
}

func (p *ec2ProviderImpl) StartEc2DescribeBatchProcessing(ctx context.Context) {
	startTime := time.Now()
	var instanceIDList []string
	for {
		var instanceID string
		select {
		case instanceID = <-p.instanceIDsChannel:
			logrus.Debugf("Received the Instance Id := %s from buffered Channel for batch processing ", instanceID)
			instanceIDList = append(instanceIDList, instanceID)
		default:
			// Waiting for more elements to get added to the buffered Channel
			// And to support the for select loop.
			time.Sleep(20 * time.Millisecond) //nolint:gosec // G118: intentional polling loop; ctx cancellation is handled by the caller via stopCh
		}
		endTime := time.Now()
		/*
			The if statement checks for empty list and ignores to make any ec2:Describe API call
			If elements are less than 100 and time of 200 millisecond has elapsed it will make the
			ec2:DescribeInstances call with as many elements in the list.
			It is also possible that if the system gets more than 99 elements in the list in less than
			200 milliseconds time it will the ec2:DescribeInstances call and that's our whole point of
			optimization here. Also for FYI we have client level rate limiting which is what this
			ec2:DescribeInstances call will make so this call is also rate limited.
		*/
		if (len(instanceIDList) > 0 && (endTime.Sub(startTime).Milliseconds()) > maxWaitIntervalForBatch) || len(instanceIDList) > maxInstancesBatchSize {
			startTime = time.Now()
			dupInstanceList := make([]string, len(instanceIDList))
			copy(dupInstanceList, instanceIDList)
			go p.getPrivateDNSAndPublishToCache(ctx, dupInstanceList)
			instanceIDList = nil
		}
	}
}

func (p *ec2ProviderImpl) getPrivateDNSAndPublishToCache(ctx context.Context, instanceIDList []string) {
	// Look up instance from EC2 API
	logrus.Infof("Making Batch Query to DescribeInstances for %v instances ", len(instanceIDList))
	metrics.Get().EC2DescribeInstanceCallCount.Inc()
	output, err := p.ec2.DescribeInstances(ctx, &ec2.DescribeInstancesInput{
		InstanceIds: instanceIDList,
	})
	if err != nil {
		logrus.Errorf("Batch call failed querying private DNS from EC2 API for nodes [%s] : with error = []%s ", instanceIDList, err.Error())
		if code := ec2ErrorResponseCode(err); code != "" {
			metrics.Get().EC2Responses.WithLabelValues(code, p.region).Inc()
		} else {
			metrics.Get().EC2ConnectionFailure.WithLabelValues(p.region).Inc()
		}
	} else {
		metrics.Get().EC2Responses.WithLabelValues(ec2SuccessResponseCode(output.ResultMetadata), p.region).Inc()
		if output.NextToken != nil {
			logrus.Debugf("Successfully got the batch result , output.NextToken = %s ", *output.NextToken)
		} else {
			logrus.Debugf("Successfully got the batch result , output.NextToken is nil ")
		}
		// Adding the result to the instance cache as well as removing from the requestQueueMap.
		for _, reservation := range output.Reservations {
			for _, instance := range reservation.Instances {
				details := EC2InstanceDetails{
					InstanceID:     aws.ToString(instance.InstanceId),
					PrivateDNSName: aws.ToString(instance.PrivateDnsName),
				}
				if instance.IamInstanceProfile != nil {
					details.InstanceProfileARN = aws.ToString(instance.IamInstanceProfile.Arn)
				}
				p.setInstanceCache(details)
			}
		}
	}

	logrus.Debugf("Removing instances from request Queue after getting response from Ec2")
	for _, id := range instanceIDList {
		p.unsetRequestInFlightForInstanceID(id)
	}
}

func applySTSRequestHeaders(stsCfg *aws.Config, sourceARN string) *aws.Config {
	// parse both source account and source arn from the sourceARN, and add them as headers to the STS client
	if sourceARN != "" {
		sourceAcct, err := getSourceAccount(sourceARN)
		if err != nil {
			panic(fmt.Sprintf("%s is not a valid arn, err: %v", sourceARN, err))
		}
		reqHeaders := map[string]string{
			headerSourceAccount: sourceAcct,
			headerSourceArn:     sourceARN,
		}
		// Add headers to STS API calls
		stsCfg.APIOptions = append(stsCfg.APIOptions, func(stack *smithymiddleware.Stack) error {
			return stack.Build.Add(smithymiddleware.BuildMiddlewareFunc("STSHeaderMiddleware", func(
				ctx context.Context, in smithymiddleware.BuildInput, next smithymiddleware.BuildHandler,
			) (smithymiddleware.BuildOutput, smithymiddleware.Metadata, error) {
				req, ok := in.Request.(*smithyhttp.Request)
				if ok {
					req.Header.Set(headerSourceAccount, reqHeaders[headerSourceAccount])
					req.Header.Set(headerSourceArn, reqHeaders[headerSourceArn])
				}
				return next.HandleBuild(ctx, in)
			}), smithymiddleware.Before)
		})

		logrus.Infof("configuring STS client with extra headers, %v", reqHeaders)
	}
	return stsCfg
}

// getSourceAccount constructs source acct and return them for use
func getSourceAccount(roleARN string) (string, error) {
	// ARN format (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html)
	// arn:partition:service:region:account-id:resource-type/resource-id
	// IAM format, region is always blank
	// arn:aws:iam::account:role/role-name-with-path
	if !arn.IsARN(roleARN) {
		return "", fmt.Errorf("incorrect ARN format for role %s", roleARN)
	}

	parsedArn, err := arn.Parse(roleARN)
	if err != nil {
		return "", err
	}

	return parsedArn.AccountID, nil
}
