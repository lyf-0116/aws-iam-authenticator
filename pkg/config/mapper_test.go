package config

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func init() {
	SSORoleMatchEnabled = true
}

func TestSSORoleMapping(t *testing.T) {
	rm := RoleMapping{
		SSO: &SSOARNMatcher{
			PermissionSetName: "ViewOnlyAccess",
			AccountID:         "012345678912",
		},
		Username: "admin",
		Groups:   []string{"system:masters"},
	}

	expectedKey := "arn:aws:iam::012345678912:role/awsreservedsso_viewonlyaccess_*"
	actualKey := rm.Key()

	if !reflect.DeepEqual(actualKey, expectedKey) {
		t.Errorf("RoleMapping.Key() does not match expected value.\nActual:   %v\nExpected: %v", actualKey, expectedKey)
	}

	expectedMatch := "arn:aws:iam::012345678912:role/awsreservedsso_viewonlyaccess_abcdefg"
	matches := rm.Matches(expectedMatch)
	if !matches {
		t.Errorf("RoleMapping %v did not match %s", rm, expectedMatch)
	}

	unexpectedMatch := "arn:aws:iam::012345678912:role/awsreservedsso_billing_hijklmn"
	matches = rm.Matches(unexpectedMatch)
	if matches {
		t.Errorf("RoleMapping %v unexpectedly matched %s", rm, unexpectedMatch)
	}

	err := rm.Validate()
	if err != nil {
		t.Errorf("Received error %v validating RoleMapping %v", err, rm)
	}

	invalidRoleMappings := []RoleMapping{
		{
			RoleARN: "",
			SSO: &SSOARNMatcher{
				Partition:         "aws-nk", // invalid
				AccountID:         "012345678912",
				PermissionSetName: "ViewOnlyAccess",
			},
		},
		{
			RoleARN: "",
			SSO: &SSOARNMatcher{
				Partition:         "aws",
				AccountID:         "0123456789", // too short
				PermissionSetName: "ViewOnlyAccess",
			},
		},
		{
			RoleARN: "",
			SSO: &SSOARNMatcher{
				Partition:         "aws",
				AccountID:         "012345678912",
				PermissionSetName: "ViewOnlyAccess*", // contains disallowed chars
			},
		},
	}
	for _, invalidRoleMapping := range invalidRoleMappings {
		err = invalidRoleMapping.Validate()
		if err == nil {
			t.Errorf("Invalid RoleMapping %+v with SSO %+v did not raise error when validated", invalidRoleMapping, invalidRoleMapping.SSO)
		}
	}
}

func TestRoleARNMapping(t *testing.T) {
	rm := RoleMapping{
		RoleARN:  "arn:aws:iam::012345678912:role/KubeAdmin",
		Username: "admin",
		Groups:   []string{"system:masters"},
	}

	expectedKey := "arn:aws:iam::012345678912:role/kubeadmin"
	actualKey := rm.Key()

	if !reflect.DeepEqual(actualKey, expectedKey) {
		t.Errorf("RoleMapping.Key() does not match expected value.\nActual:   %v\nExpected: %v", actualKey, expectedKey)
	}

	expectedMatch := "arn:aws:iam::012345678912:role/KubeAdmin"
	matches := rm.Matches(expectedMatch)
	if !matches {
		t.Errorf("RoleMapping %v did not match %s", rm, expectedMatch)
	}

	unexpectedMatch := "arn:aws:iam::012345678912:role/notKubeAdmin"
	matches = rm.Matches(unexpectedMatch)
	if matches {
		t.Errorf("RoleMapping %v unexpectedly matched %s", rm, unexpectedMatch)
	}

	err := rm.Validate()
	if err != nil {
		t.Errorf("Received error %v validating RoleMapping %v", err, rm)
	}

	invalidRoleMapping := RoleMapping{
		RoleARN: "",
		SSO:     nil,
	}
	err = invalidRoleMapping.Validate()
	if err == nil {
		t.Errorf("Invalid RoleMapping %v did not raise error when validated", invalidRoleMapping)
	}
}

func TestSelectRoleMappingMostSpecific(t *testing.T) {
	broad := RoleMapping{
		SSO: &SSOARNMatcher{
			PermissionSetName: "PowerUser",
			AccountID:         "012345678912",
		},
		Username: "power-user",
	}
	narrow := RoleMapping{
		SSO: &SSOARNMatcher{
			PermissionSetName: "PowerUser_ReadOnly",
			AccountID:         "012345678912",
		},
		Username: "power-user-read-only",
	}
	mappings := map[string]RoleMapping{
		broad.Key():  broad,
		narrow.Key(): narrow,
	}

	subject := "arn:aws:iam::012345678912:role/awsreservedsso_poweruser_readonly_abcdefg"
	actual, found, err := SelectRoleMapping(subject, mappings)
	if err != nil {
		t.Fatalf("SelectRoleMapping() returned unexpected error: %v", err)
	}
	if !found {
		t.Fatal("SelectRoleMapping() did not find a match")
	}
	if !reflect.DeepEqual(actual, narrow) {
		t.Errorf("SelectRoleMapping() = %+v, want %+v", actual, narrow)
	}

	subject = "arn:aws:iam::012345678912:role/awsreservedsso_poweruser_abcdefg"
	actual, found, err = SelectRoleMapping(subject, mappings)
	if err != nil {
		t.Fatalf("SelectRoleMapping() returned unexpected error: %v", err)
	}
	if !found {
		t.Fatal("SelectRoleMapping() did not find a match")
	}
	if !reflect.DeepEqual(actual, broad) {
		t.Errorf("SelectRoleMapping() = %+v, want %+v", actual, broad)
	}
}

func TestSelectRoleMappingAmbiguous(t *testing.T) {
	first := RoleMapping{
		RoleARN:  "arn:aws:iam::012345678912:role/example",
		Username: "first",
	}
	second := RoleMapping{
		RoleARN:  "arn:aws:iam::012345678912:role/example",
		Username: "second",
	}
	mappings := map[string]RoleMapping{
		"first":  first,
		"second": second,
	}

	_, found, err := SelectRoleMapping(strings.ToLower(first.RoleARN), mappings)
	if found {
		t.Error("SelectRoleMapping() found a mapping for an ambiguous subject")
	}
	if !errors.Is(err, ErrAmbiguousRoleMapping) {
		t.Errorf("SelectRoleMapping() error = %v, want %v", err, ErrAmbiguousRoleMapping)
	}
}

func TestUserARNMapping(t *testing.T) {
	um := UserMapping{
		UserARN:  "arn:aws:iam::012345678912:user/Shanice",
		Username: "Shanice",
		Groups:   []string{"system:masters"},
	}

	expectedKey := "arn:aws:iam::012345678912:user/Shanice"
	actualKey := um.Key()

	if !reflect.DeepEqual(actualKey, expectedKey) {
		t.Errorf("UserMapping.Key() does not match expected value.\nActual:   %v\nExpected: %v", actualKey, expectedKey)
	}

	expectedMatch := "arn:aws:iam::012345678912:user/shanice"
	matches := um.Matches(expectedMatch)
	if !matches {
		t.Errorf("UserMapping %v did not match %s", um, expectedMatch)
	}

	unexpectedMatch := "arn:aws:iam::012345678912:user/notShanice"
	matches = um.Matches(unexpectedMatch)
	if matches {
		t.Errorf("UserMapping %v unexpectedly matched %s", um, unexpectedMatch)
	}

	err := um.Validate()
	if err != nil {
		t.Errorf("Received error %v validating UserMapping %v", err, um)
	}

	invalidUserMapping := UserMapping{
		UserARN: "",
	}
	err = invalidUserMapping.Validate()
	if err == nil {
		t.Errorf("Invalid UserMapping %v did not raise error when validated", invalidUserMapping)
	}
}
