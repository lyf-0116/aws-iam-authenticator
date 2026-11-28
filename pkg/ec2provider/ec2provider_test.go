package ec2provider

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/aws-iam-authenticator/pkg/metrics"
)

const (
	DescribeDelay = 100
)

type mockEc2Client struct {
	EC2API
	Reservations []*ec2types.Reservation
}

func (c *mockEc2Client) DescribeInstances(_ context.Context, in *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	// simulate the time it takes for aws to return
	time.Sleep(DescribeDelay * time.Millisecond)
	var reservations []ec2types.Reservation
	for _, res := range c.Reservations {
		var reservation ec2types.Reservation
		for _, inst := range res.Instances {
			for _, id := range in.InstanceIds {
				if id == aws.ToString(inst.InstanceId) {
					reservation.Instances = append(reservation.Instances, inst)
				}
			}
		}
		if len(reservation.Instances) > 0 {
			reservations = append(reservations, reservation)
		}
	}
	return &ec2.DescribeInstancesOutput{
		Reservations: reservations,
	}, nil
}

type mockIAMClient struct {
	IAMAPI
	instanceProfiles map[string]*iamtypes.InstanceProfile
	err              error
}

func (c *mockIAMClient) GetInstanceProfile(_ context.Context, in *iam.GetInstanceProfileInput, _ ...func(*iam.Options)) (*iam.GetInstanceProfileOutput, error) {
	if c.err != nil {
		return nil, c.err
	}
	profile, ok := c.instanceProfiles[aws.ToString(in.InstanceProfileName)]
	if !ok {
		return nil, &iamtypes.NoSuchEntityException{Message: aws.String("instance profile not found")}
	}
	return &iam.GetInstanceProfileOutput{InstanceProfile: profile}, nil
}

func newMockedEC2ProviderImpl() *ec2ProviderImpl {
	instanceCache := &ec2InstanceCache{
		cache: make(map[string]EC2InstanceDetails),
		lock:  sync.RWMutex{},
	}
	ec2Requests := &ec2Requests{
		set:  make(map[string]bool),
		lock: sync.RWMutex{},
	}
	return &ec2ProviderImpl{
		ec2:                    &mockEc2Client{},
		instanceCache:          instanceCache,
		ec2Requests:            ec2Requests,
		instanceIDsChannel:     make(chan string, maxChannelSize),
		instanceProfileRoleTTL: instanceProfileRoleCacheTTL,
		instanceProfileRoles:   make(map[string]instanceProfileRolesEntry),
	}

}

func TestGetPrivateDNSName(t *testing.T) {
	metrics.InitMetrics(prometheus.NewRegistry())
	ec2Provider := newMockedEC2ProviderImpl()
	ec2Provider.ec2 = &mockEc2Client{Reservations: prepareSingleInstanceOutput()}
	go ec2Provider.StartEc2DescribeBatchProcessing(context.TODO())
	details, err := ec2Provider.getInstanceDetails(context.TODO(), "ec2-1")
	if err != nil {
		t.Error("There is an error which is not expected when calling ec2 API with setting up mocks")
	}
	if details.PrivateDNSName != "ec2-dns-1" {
		t.Errorf("want: %v, got: %v", "ec2-dns-1", details.PrivateDNSName)
	}
}

const (
	testInstanceID       = "i-0c6f21bf1f24f9708"
	testPrivateDNSName   = "ip-172-31-27-14.ec2.internal"
	testInstanceProfile  = "arn:aws:iam::0123456789012:instance-profile/TestNodeProfile"
	testNodeRoleARN      = "arn:aws:iam::0123456789012:role/TestNodeRole"
	testOtherRoleARN     = "arn:aws:iam::0123456789012:role/OtherRole"
	testOtherProfileRole = "arn:aws:iam::0123456789012:role/ProfileRole"
)

func nodeReservations(profileARN *string) []*ec2types.Reservation {
	return []*ec2types.Reservation{
		{
			Instances: []ec2types.Instance{
				{
					InstanceId:     aws.String(testInstanceID),
					PrivateDnsName: aws.String(testPrivateDNSName),
					IamInstanceProfile: &ec2types.IamInstanceProfile{
						Arn: profileARN,
						Id:  aws.String("AIPAEXAMPLEID"),
					},
				},
			},
		},
	}
}

func newVerifyTestProvider(t *testing.T, profileARN *string, iamClient IAMAPI) *ec2ProviderImpl {
	t.Helper()
	provider := newMockedEC2ProviderImpl()
	provider.ec2 = &mockEc2Client{Reservations: nodeReservations(profileARN)}
	provider.iam = iamClient
	return provider
}

func TestVerifyInstanceIdentityMatchingRole(t *testing.T) {
	metrics.InitMetrics(prometheus.NewRegistry())
	iamClient := &mockIAMClient{
		instanceProfiles: map[string]*iamtypes.InstanceProfile{
			"TestNodeProfile": {
				Arn: aws.String(testInstanceProfile),
				Roles: []iamtypes.Role{
					{Arn: aws.String(testNodeRoleARN)},
				},
			},
		},
	}
	provider := newVerifyTestProvider(t, aws.String(testInstanceProfile), iamClient)

	details, err := provider.VerifyInstanceIdentity(context.TODO(), testInstanceID, testNodeRoleARN)
	if err != nil {
		t.Fatalf("expected verification to succeed, got error: %v", err)
	}
	if details.PrivateDNSName != testPrivateDNSName {
		t.Errorf("want private DNS %q, got %q", testPrivateDNSName, details.PrivateDNSName)
	}
	if details.InstanceProfileARN != testInstanceProfile {
		t.Errorf("want instance profile %q, got %q", testInstanceProfile, details.InstanceProfileARN)
	}
}

func TestVerifyInstanceIdentityRoleMismatch(t *testing.T) {
	metrics.InitMetrics(prometheus.NewRegistry())
	iamClient := &mockIAMClient{
		instanceProfiles: map[string]*iamtypes.InstanceProfile{
			"TestNodeProfile": {
				Arn: aws.String(testInstanceProfile),
				Roles: []iamtypes.Role{
					{Arn: aws.String(testOtherProfileRole)},
				},
			},
		},
	}
	provider := newVerifyTestProvider(t, aws.String(testInstanceProfile), iamClient)

	_, err := provider.VerifyInstanceIdentity(context.TODO(), testInstanceID, testOtherRoleARN)
	if err == nil {
		t.Fatal("expected verification to fail when the caller role is not attached to the instance profile")
	}
	var nodeIdentityErr NodeIdentityError
	if !errors.As(err, &nodeIdentityErr) || !nodeIdentityErr.Mismatch {
		t.Fatalf("expected a NodeIdentityError with Mismatch=true, got %T: %v", err, err)
	}
}

func TestVerifyInstanceIdentityWithoutInstanceProfile(t *testing.T) {
	metrics.InitMetrics(prometheus.NewRegistry())
	provider := newVerifyTestProvider(t, nil, &mockIAMClient{})

	_, err := provider.VerifyInstanceIdentity(context.TODO(), testInstanceID, testNodeRoleARN)
	if err == nil {
		t.Fatal("expected verification to fail when the instance has no attached instance profile")
	}
	var nodeIdentityErr NodeIdentityError
	if !errors.As(err, &nodeIdentityErr) || !nodeIdentityErr.Mismatch {
		t.Fatalf("expected a NodeIdentityError with Mismatch=true, got %T: %v", err, err)
	}
}

func TestVerifyInstanceIdentityIAMFailure(t *testing.T) {
	metrics.InitMetrics(prometheus.NewRegistry())
	iamClient := &mockIAMClient{err: errors.New("iam unavailable")}
	provider := newVerifyTestProvider(t, aws.String(testInstanceProfile), iamClient)

	_, err := provider.VerifyInstanceIdentity(context.TODO(), testInstanceID, testNodeRoleARN)
	if err == nil {
		t.Fatal("expected verification to fail when IAM cannot be queried")
	}
	var nodeIdentityErr NodeIdentityError
	if !errors.As(err, &nodeIdentityErr) || nodeIdentityErr.Mismatch {
		t.Fatalf("expected a NodeIdentityError with Mismatch=false, got %T: %v", err, err)
	}
}

func TestVerifyInstanceIdentityCachesProfileRoles(t *testing.T) {
	metrics.InitMetrics(prometheus.NewRegistry())
	iamClient := &mockIAMClient{
		instanceProfiles: map[string]*iamtypes.InstanceProfile{
			"TestNodeProfile": {
				Arn: aws.String(testInstanceProfile),
				Roles: []iamtypes.Role{
					{Arn: aws.String(testNodeRoleARN)},
				},
			},
		},
	}
	provider := newVerifyTestProvider(t, aws.String(testInstanceProfile), iamClient)

	if _, err := provider.VerifyInstanceIdentity(context.TODO(), testInstanceID, testNodeRoleARN); err != nil {
		t.Fatalf("first verification failed: %v", err)
	}
	// The second call must reuse the cached profile roles; break the IAM client
	// to prove no additional GetInstanceProfile call is made.
	provider.iam = &mockIAMClient{err: errors.New("IAM should not be called again")}
	if _, err := provider.VerifyInstanceIdentity(context.TODO(), testInstanceID, testNodeRoleARN); err != nil {
		t.Fatalf("second verification should reuse cached profile roles, got: %v", err)
	}
}

func TestVerifyInstanceIdentityRejectsMismatchedProfileARN(t *testing.T) {
	metrics.InitMetrics(prometheus.NewRegistry())
	// EC2 reports a profile in one account, but IAM resolves the same profile
	// name to a profile in a different account (cross-account same-name case).
	iamClient := &mockIAMClient{
		instanceProfiles: map[string]*iamtypes.InstanceProfile{
			"TestNodeProfile": {
				Arn: aws.String("arn:aws:iam::999999999999:instance-profile/TestNodeProfile"),
				Roles: []iamtypes.Role{
					{Arn: aws.String(testNodeRoleARN)},
				},
			},
		},
	}
	provider := newVerifyTestProvider(t, aws.String(testInstanceProfile), iamClient)

	_, err := provider.VerifyInstanceIdentity(context.TODO(), testInstanceID, testNodeRoleARN)
	if err == nil {
		t.Fatal("expected verification to fail when the resolved profile ARN does not match EC2")
	}
	var nodeIdentityErr NodeIdentityError
	if !errors.As(err, &nodeIdentityErr) || nodeIdentityErr.Mismatch {
		t.Fatalf("expected a NodeIdentityError with Mismatch=false, got %T: %v", err, err)
	}
}

func TestInstanceProfileNameFromARN(t *testing.T) {
	cases := []struct {
		name    string
		arn     string
		want    string
		wantErr bool
	}{
		{name: "simple profile", arn: "arn:aws:iam::0123456789012:instance-profile/TestNodeProfile", want: "TestNodeProfile"},
		{name: "path based profile", arn: "arn:aws-cn:iam::0123456789012:instance-profile/path/to/Node", want: "path/to/Node"},
		{name: "wrong resource", arn: "arn:aws:iam::0123456789012:role/TestNodeRole", wantErr: true},
		{name: "invalid arn", arn: "not-an-arn", wantErr: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := instanceProfileNameFromARN(c.arn)
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, c.wantErr)
			}
			if got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func prepareSingleInstanceOutput() []*ec2types.Reservation {
	reservations := []*ec2types.Reservation{
		{
			Groups: nil,
			Instances: []ec2types.Instance{
				{
					InstanceId:     aws.String("ec2-1"),
					PrivateDnsName: aws.String("ec2-dns-1"),
				},
			},
			OwnerId:       nil,
			RequesterId:   nil,
			ReservationId: nil,
		},
	}
	return reservations
}

func TestGetPrivateDNSNameWithBatching(t *testing.T) {
	metrics.InitMetrics(prometheus.NewRegistry())
	ec2Provider := newMockedEC2ProviderImpl()
	reservations := prepare100InstanceOutput()
	ec2Provider.ec2 = &mockEc2Client{Reservations: reservations}
	go ec2Provider.StartEc2DescribeBatchProcessing(context.TODO())
	var wg sync.WaitGroup
	for i := 1; i < 101; i++ {
		instanceString := "ec2-" + strconv.Itoa(i)
		dnsString := "ec2-dns-" + strconv.Itoa(i)
		wg.Add(1)
		// This code helps test the batch functionality twice
		if i == 50 {
			time.Sleep(200 * time.Millisecond)
		}
		go getPrivateDNSName(ec2Provider, instanceString, dnsString, t, &wg)
	}
	wg.Wait()
}

func getPrivateDNSName(ec2provider *ec2ProviderImpl, instanceString string, dnsString string, t *testing.T, wg *sync.WaitGroup) {
	defer wg.Done()
	details, err := ec2provider.getInstanceDetails(context.TODO(), instanceString)
	if err != nil {
		t.Error("There is an error which is not expected when calling ec2 API with setting up mocks")
	}
	if details.PrivateDNSName != dnsString {
		t.Errorf("want: %v, got: %v", dnsString, details.PrivateDNSName)
	}
}

func prepare100InstanceOutput() []*ec2types.Reservation {

	var reservations []*ec2types.Reservation

	for i := 1; i < 101; i++ {
		instanceString := "ec2-" + strconv.Itoa(i)
		dnsString := "ec2-dns-" + strconv.Itoa(i)
		instance := ec2types.Instance{
			InstanceId:     aws.String(instanceString),
			PrivateDnsName: aws.String(dnsString),
		}
		var instances []ec2types.Instance
		instances = append(instances, instance)
		res1 := &ec2types.Reservation{
			Groups:        nil,
			Instances:     instances,
			OwnerId:       nil,
			RequesterId:   nil,
			ReservationId: nil,
		}
		reservations = append(reservations, res1)
	}
	return reservations

}

func TestGetSourceAcctAndArn(t *testing.T) {
	type args struct {
		roleARN string
	}
	tests := []struct {
		name    string
		args    args
		want    string
		wantErr bool
	}{
		{
			name: "corect role arn",
			args: args{
				roleARN: "arn:aws:iam::123456789876:role/test-cluster",
			},
			want:    "123456789876",
			wantErr: false,
		},
		{
			name: "incorrect role arn",
			args: args{
				roleARN: "arn:aws:iam::123456789876",
			},
			want:    "",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := getSourceAccount(tt.args.roleARN)
			if (err != nil) != tt.wantErr {
				t.Errorf("GetSourceAccount() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("GetSourceAccount() got = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestApplySTSRequestHeaders(t *testing.T) {
	tests := []struct {
		name            string
		headerSourceArn string
		want            map[string]string
		wantErr         bool
	}{
		{
			name:            "header with source arn",
			headerSourceArn: "arn:aws:eks:us-east-1:123456789012:MyCluster/res1",
			want: map[string]string{
				headerSourceAccount: "123456789012",
				headerSourceArn:     "arn:aws:eks:us-east-1:123456789012:MyCluster/res1",
			},
			wantErr: false,
		},
		{
			name:            "header without source arn",
			headerSourceArn: "",
			want: map[string]string{
				headerSourceAccount: "",
				headerSourceArn:     "",
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var capturedHeaders map[string]string
			mockRT := &MockRoundTripper{
				VerifyHeaders: func(headers http.Header) error {
					capturedHeaders = make(map[string]string)
					capturedHeaders[headerSourceAccount] = headers.Get(headerSourceAccount)
					capturedHeaders[headerSourceArn] = headers.Get(headerSourceArn)
					return nil
				},
			}

			cfg := aws.Config{
				Region: "us-west-2",
				Credentials: aws.NewCredentialsCache(credentials.NewStaticCredentialsProvider(
					"AKID", "SECRET", "SESSION")),
				HTTPClient: &http.Client{
					Transport: mockRT,
				},
			}
			stsClient := sts.NewFromConfig(*applySTSRequestHeaders(&cfg, tt.headerSourceArn))
			_, err := stsClient.GetCallerIdentity(context.TODO(), &sts.GetCallerIdentityInput{})
			if err != nil {
				t.Errorf("error making sts client call, %v", err)
			}

			// Verify headers
			for k, v := range tt.want {
				if v != "" {
					got, ok := capturedHeaders[k]
					if !ok {
						t.Errorf("header %s not found", k)
						return
					}
					if got != v {
						t.Errorf("header %s = %v, want %v", k, got, v)
					}
				}
			}
		})
	}
}

type MockRoundTripper struct {
	ExpectedHeaders map[string]string
	VerifyHeaders   func(headers http.Header) error
}

func (m *MockRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := m.VerifyHeaders(req.Header); err != nil {
		return nil, err
	}

	resp := &http.Response{
		StatusCode: 200,
		Body:       nil,
	}

	return resp, nil
}

type statusRoundTripper struct {
	status int
	body   string
	err    error
}

func (s *statusRoundTripper) RoundTrip(_ *http.Request) (*http.Response, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &http.Response{
		StatusCode: s.status,
		Header:     make(http.Header),
		// Body must be non-nil: the EC2 error deserializer io.Copy's from it.
		Body: io.NopCloser(strings.NewReader(s.body)),
	}, nil
}

func newTestEC2Client(rt http.RoundTripper) *ec2.Client {
	cfg := aws.Config{
		Region: "us-west-2",
		Credentials: aws.NewCredentialsCache(credentials.NewStaticCredentialsProvider(
			"AKID", "SECRET", "SESSION")),
		HTTPClient:       &http.Client{Transport: rt},
		RetryMaxAttempts: 1,
	}
	return ec2.NewFromConfig(cfg)
}

func TestEc2ResponseCodeWithRealSDKError(t *testing.T) {
	// Shape the real ec2query deserializer expects (Errors>Error>Code/Message).
	errorBody := func(code, msg string) string {
		return `<Response><Errors><Error><Code>` + code + `</Code><Message>` + msg +
			`</Message></Error></Errors><RequestID>test-request-id</RequestID></Response>`
	}

	tests := []struct {
		name string
		rt   *statusRoundTripper
		want string
	}{
		{
			name: "400 throttling response",
			rt: &statusRoundTripper{
				status: 400,
				body:   errorBody("RequestLimitExceeded", "Rate exceeded"),
			},
			want: "400",
		},
		{
			name: "400 invalid instance id",
			rt: &statusRoundTripper{
				status: 400,
				body:   errorBody("InvalidInstanceID.NotFound", "The instance ID does not exist"),
			},
			want: "400",
		},
		{
			name: "403 unauthorized",
			rt: &statusRoundTripper{
				status: 403,
				body:   errorBody("UnauthorizedOperation", "You are not authorized"),
			},
			want: "403",
		},
		{
			name: "503 service unavailable",
			rt: &statusRoundTripper{
				status: 503,
				body:   errorBody("ServiceUnavailable", "Service unavailable"),
			},
			want: "503",
		},
		{
			name: "transport failure (no HTTP response)",
			rt: &statusRoundTripper{
				err: errors.New("dial tcp 10.0.0.1:443: connect: connection refused"),
			},
			want: "",
		},
		{
			name: "200 success",
			rt: &statusRoundTripper{
				status: 200,
				body:   "",
			},
			want: "200",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := newTestEC2Client(tt.rt)
			output, err := client.DescribeInstances(context.TODO(), &ec2.DescribeInstancesInput{
				InstanceIds: []string{"i-1234567890abcdef0"},
			})
			if err == nil {
				if got := ec2SuccessResponseCode(output.ResultMetadata); got != tt.want {
					t.Errorf("ec2SuccessResponseCode() = %q, want %q", got, tt.want)
				}
				return
			}
			if got := ec2ErrorResponseCode(err); got != tt.want {
				t.Errorf("ec2ResponseCode() = %q, want %q (err was: %v)", got, tt.want, err)
			}
		})
	}
}

func TestEc2ResponseCode(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "nil error",
			err:  nil,
			want: "",
		},
		{
			name: "response error with zero status",
			err: &smithyhttp.ResponseError{
				Response: &smithyhttp.Response{Response: &http.Response{StatusCode: 0}},
				Err:      errors.New("x"),
			},
			want: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ec2ErrorResponseCode(tt.err)
			if got != tt.want {
				t.Errorf("ec2ResponseCode() = %q, want %q", got, tt.want)
			}
		})
	}
}
