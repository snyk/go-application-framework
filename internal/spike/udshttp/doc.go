// Package udshttp is a SPIKE (EE-4315) that checks whether HTTP/1.1 over a
// local Unix domain socket works as the managed-mode daemon transport on
// Windows, and how far WSL can reach a Windows-side socket.
//
// It is not production code and must not be imported from pkg/ or from
// product workflows. Delete or replace it after the spike findings land
// in the pitch.
//
// The stub HTTP surface mirrors the pitch contract only:
//
//	GET /profiles/{profile}/oauth/client_credentials/client
//	GET /profiles/{profile}/oauth/client_credentials/assertion
//
// Every response carries x-snyk-daemon-version. Bodies are dummy JSON.
package udshttp
