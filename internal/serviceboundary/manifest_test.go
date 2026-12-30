package serviceboundary

import "testing"

func TestCurrentManifestsValidate(t *testing.T) {
	for _, manifest := range []Manifest{Managed(), ServerDevelopment(), LocalDirect()} {
		if err := Validate(manifest); err != nil {
			t.Fatalf("validate %+v: %v", manifest, err)
		}
	}
}

func TestManifestRejectsDriftAndMixedAuthority(t *testing.T) {
	tests := []Manifest{
		{},
		func() Manifest { value := Managed(); value.SchemaVersion++; return value }(),
		func() Manifest { value := Managed(); value.Billing = "external-provider"; return value }(),
		func() Manifest { value := Managed(); value.RemoteFileContent = "instance-database"; return value }(),
		func() Manifest { value := ServerDevelopment(); value.AuditRecords = "endpoint-local"; return value }(),
		func() Manifest { value := LocalDirect(); value.AccountRecords = "instance-database"; return value }(),
		func() Manifest { value := LocalDirect(); value.Mode = ModeManagedSelfHosted; return value }(),
	}
	for index, manifest := range tests {
		if err := Validate(manifest); err == nil {
			t.Fatalf("case %d accepted invalid manifest: %+v", index, manifest)
		}
	}
}

func TestServerManifestFollowsAuthenticationMode(t *testing.T) {
	if got := Server(true); got != Managed() {
		t.Fatalf("authenticated server manifest = %+v", got)
	}
	if got := Server(false); got != ServerDevelopment() {
		t.Fatalf("development server manifest = %+v", got)
	}
}
