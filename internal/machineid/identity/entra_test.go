package identity

import (
	"errors"
	"testing"
)

func TestNormalizeEntraDeviceID(t *testing.T) {
	t.Parallel()

	const canonical = "3de72294-4e51-45b4-852c-6e568c585b0e"
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "canonical form is kept", raw: canonical, want: canonical},
		{name: "upper case is lowered", raw: "3DE72294-4E51-45B4-852C-6E568C585B0E", want: canonical},
		{name: "braces are dropped", raw: "{3de72294-4e51-45b4-852c-6e568c585b0e}", want: canonical},
		{name: "surrounding whitespace is trimmed", raw: " " + canonical + "\r\n", want: canonical},
		{name: "empty is none", raw: "", want: ""},
		{name: "nil UUID is none", raw: "00000000-0000-0000-0000-000000000000", want: ""},
		{name: "not a UUID is none", raw: "not-a-device-id", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := normalizeEntraDeviceID(tt.raw); got != tt.want {
				t.Fatalf("normalizeEntraDeviceID(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
}

func TestEntraDeviceID_NormalizesWhatWindowsReports(t *testing.T) {
	original := readEntraDeviceID
	t.Cleanup(func() { readEntraDeviceID = original })
	readEntraDeviceID = func() (string, error) { return "{3DE72294-4E51-45B4-852C-6E568C585B0E}", nil }

	id, err := EntraDeviceID()
	if err != nil {
		t.Fatalf("EntraDeviceID() error = %v, want nil", err)
	}
	if want := "3de72294-4e51-45b4-852c-6e568c585b0e"; id != want {
		t.Fatalf("EntraDeviceID() = %q, want %q", id, want)
	}
}

func TestEntraDeviceID_NoneIsEmptyWithoutError(t *testing.T) {
	original := readEntraDeviceID
	t.Cleanup(func() { readEntraDeviceID = original })
	readEntraDeviceID = func() (string, error) { return "", nil }

	id, err := EntraDeviceID()
	if err != nil || id != "" {
		t.Fatalf("EntraDeviceID() = %q, %v, want empty and nil", id, err)
	}
}

func TestEntraDeviceID_WrapsQueryErrors(t *testing.T) {
	cause := errors.New("query failed")
	original := readEntraDeviceID
	t.Cleanup(func() { readEntraDeviceID = original })
	readEntraDeviceID = func() (string, error) { return "", cause }

	id, err := EntraDeviceID()
	if !errors.Is(err, cause) {
		t.Fatalf("EntraDeviceID() error = %v, want it to wrap %v", err, cause)
	}
	if id != "" {
		t.Fatalf("EntraDeviceID() = %q, want empty on error", id)
	}
}
