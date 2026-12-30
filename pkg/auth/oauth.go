package auth

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/jws"
)

type arrayClaimSet struct {
	// NOTE: The original jws package models audience with a string, not a
	// []string. This fails to parse Snyk JWTs.
	Aud []string `json:"aud"`
}

// GetAudienceClaimFromOauthToken returns the API URL specified by the audience claim in a JWT
// token established by a prior OAuth authentication flow.
//
// Returns an empty string if an OAuth token is not available, cannot be parsed,
// or lacks such an audience claim, along with an error that may have occurred
// in the attempt to parse it.
func GetAudienceClaimFromOauthToken(oauthTokenString string) ([]string, error) {
	if oauthTokenString == "" {
		return []string{}, nil
	}
	var token oauth2.Token
	if err := json.Unmarshal([]byte(oauthTokenString), &token); err != nil {
		return []string{}, err
	}

	return readAudience(&token)
}

// readAudience returns the first audience claim from an OAuth2 access token, or
// an error which prevented its parsing.
//
// https://datatracker.ietf.org/doc/html/rfc7519#section-4.1.3
// Audience can be an array or a single value.
//
// If the claim is not present, an empty string is returned.
//
// This function was derived from https://pkg.go.dev/golang.org/x/oauth2/jws#Decode,
// which is licensed as follows:
//
// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
func readAudience(token *oauth2.Token) ([]string, error) {
	decoded, err := decodeTokenPayload(token.AccessToken)
	if err != nil {
		return []string{}, err
	}
	return audienceFromPayload(decoded)
}

func decodeTokenPayload(accessToken string) ([]byte, error) {
	s := strings.Split(accessToken, ".")
	if len(s) < 2 {
		return nil, errors.New("jws: invalid token received")
	}
	return base64.RawURLEncoding.DecodeString(s[1])
}

// authorizedParty returns the azp claim of a token payload, or "" when there is none.
func authorizedParty(payload []byte) string {
	var claims struct {
		Azp string `json:"azp"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return ""
	}
	return claims.Azp
}

func audienceFromPayload(decoded []byte) ([]string, error) {
	// try decode as array
	c := arrayClaimSet{}
	err := json.NewDecoder(bytes.NewBuffer(decoded)).Decode(&c)
	if err == nil {
		return c.Aud, nil
	}
	// try decode as single value
	claimset := jws.ClaimSet{}
	err = json.NewDecoder(bytes.NewBuffer(decoded)).Decode(&claimset)
	if err != nil {
		return []string{}, err
	}
	return []string{claimset.Aud}, nil
}
