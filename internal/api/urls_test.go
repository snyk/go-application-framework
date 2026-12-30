package api

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var instanceList = []string{
	"snyk.io",
	"fedramp-alpha.snykgov",
	"au.snyk.io",
	"dev.snyk.io",
}

func Test_GetCanonicalApiUrlFromString(t *testing.T) {
	for _, instance := range instanceList {
		inputList := []string{
			"https://" + instance + ".io/api/v1",
			"https://" + instance + ".io/api",
			"https://app." + instance + ".io/api",
			"https://app." + instance + ".io/api/v1",
			"https://api." + instance + ".io/api/v1",
			"https://api." + instance + ".io/v1",
			"https://api." + instance + ".io",
			"https://api." + instance + ".io?something=here",
		}

		expected := "https://api." + instance + ".io"

		for _, input := range inputList {
			actual, err := GetCanonicalApiUrlFromString(input)
			t.Log(input, actual)
			assert.Nil(t, err)
			assert.Equal(t, expected, actual)
		}
	}
}

func Test_GetCanonicalApiUrlFromString_Edgecases(t *testing.T) {
	inputList := []string{
		"https://127.0.0.1/api/v1",
		"https://127.0.0.1:9000/api/v1",
		"https://localhost:9000/api/v1",
		"https://localhost/api",
		"http://alpha:omega@localhost:9000",
		"http://stella:8000",
		"http://192.168.2.1/v1",
		"http://192.168.2.1:8080/v1",
		"http://[2001:db8::]/v1",
		"http://[2001:db8::]:8080/v1",
		" https://APP.Snyk.io:443/v1\n",
		"http://LOCALHOST:0080/api",
		"http://[::1]:80",
	}

	expectedList := []string{
		"https://127.0.0.1/api",
		"https://127.0.0.1:9000/api",
		"https://localhost:9000/api",
		"https://localhost/api",
		"http://alpha:omega@localhost:9000",
		"http://stella:8000",
		"http://192.168.2.1",
		"http://192.168.2.1:8080",
		"http://[2001:db8::]",
		"http://[2001:db8::]:8080",
		"https://api.snyk.io",
		"http://localhost/api",
		"http://[::1]",
	}

	for i, input := range inputList {
		expected := expectedList[i]
		actual, err := GetCanonicalApiUrlFromString(input)
		t.Log(input, actual)
		assert.Nil(t, err)
		assert.Equal(t, expected, actual)
	}
}

func Test_GetCanonicalApiUrlFromString_Fail(t *testing.T) {
	actual, err := GetCanonicalApiUrlFromString(":not/a/url")
	assert.NotNil(t, err)
	assert.Equal(t, "", actual)
}

func Test_DeriveAppUrl(t *testing.T) {
	for _, instance := range instanceList {
		expected := "https://app." + instance
		actual, err := DeriveAppUrl("https://api." + instance)
		assert.Nil(t, err)
		assert.Equal(t, expected, actual)
	}
}

func Test_isImmutableHost(t *testing.T) {
	hostlistLocalhost := []string{"localhost", "localhost:3123", "127.0.0.1", "127.0.0.1:437", "[::1]:3212"}
	hostlistNonLocalhost := []string{"snyk.io"}

	for _, host := range hostlistLocalhost {
		assert.True(t, isImmutableHost(host))
	}

	for _, host := range hostlistNonLocalhost {
		assert.False(t, isImmutableHost(host), host)
	}
}

func Test_GetCanonicalApiOrigin(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{raw: "HTTPS://APP.EU.SNYK.IO/api/v1?x=1", want: "https://api.eu.snyk.io"},
		{raw: "  https://api.snyk.io?  ", want: "https://api.snyk.io"},
		{raw: "https://app.eu.snyk.io/api/v1?", want: "https://api.eu.snyk.io"},
		{raw: "https://api.snyk.io/v1#section", want: "https://api.snyk.io"},
		{raw: "https://api.snyk.io:443/v1", want: "https://api.snyk.io"},
		{raw: "https://api.snyk.io:0443/v1", want: "https://api.snyk.io"},
		{raw: "https://api.snyk.io:80/", want: "https://api.snyk.io:80"},
		{raw: "http://api.snyk.io:443/", want: "http://api.snyk.io:443"},
		{raw: "https://api.snyk.io:", want: "https://api.snyk.io"},
		{raw: "http://127.0.0.1:80/", want: "http://127.0.0.1"},
		{raw: "http://127.0.0.1:0080/", want: "http://127.0.0.1"},
		{raw: "http://127.0.0.1:08080/", want: "http://127.0.0.1:8080"},
		{raw: "http://127.0.0.1:54321/", want: "http://127.0.0.1:54321"},
		{raw: "http://[::1]:8080/", want: "http://[::1]:8080"},
		{raw: "http://[::1]:80/", want: "http://[::1]"},
	} {
		got, err := GetCanonicalApiOrigin(tc.raw)
		require.NoError(t, err, tc.raw)
		assert.Equal(t, tc.want, got, tc.raw)
	}

	for _, bad := range []string{
		"",
		"   ",
		"not-a-url",
		"ftp://api.snyk.io",
		"https://user:pass@api.snyk.io",
		"https://:443",
		"https://:",
		"https://api.snyk.io:0",
		"https://api.snyk.io:65536",
		"https://api.snyk.io:99999",
	} {
		got, err := GetCanonicalApiOrigin(bad)
		require.Error(t, err, bad)
		assert.Empty(t, got, bad)
		assert.Contains(t, err.Error(), "valid http(s) URL", bad)
	}
}
