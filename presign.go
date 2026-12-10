package escher

import (
	"net/url"
	"strconv"
	"strings"
)

const presignedBody = "UNSIGNED-PAYLOAD"

// SignedURL returns urlToSign extended with the Escher query parameters, so it
// can be used without an auth header for the given number of seconds. Only the
// host is signed. A URL fragment is kept but not signed.
func (config EscherConfig) SignedURL(method string, urlToSign string, expires int) (string, error) {
	urlToSign, fragment, _ := strings.Cut(urlToSign, "#")

	u, err := url.Parse(urlToSign)
	if err != nil {
		return "", err
	}

	params := url.Values{}
	params.Set(config.queryKey("Algorithm"), config.AlgoPrefix+"-HMAC-"+config.HashAlgo)
	params.Set(config.queryKey("Credentials"), config.generateCredentials())
	params.Set(config.queryKey("Date"), config.Date)
	params.Set(config.queryKey("Expires"), strconv.Itoa(expires))
	params.Set(config.queryKey("SignedHeaders"), "host")

	if u.RawQuery != "" {
		u.RawQuery += "&"
	}
	u.RawQuery += params.Encode()

	parsed := parsePathQuery(u.RequestURI())
	signature := config.presignedSignature(method, parsed.Path, parsed.Query, u.Host)

	signedURL := u.String() + "&" + url.QueryEscape(config.queryKey("Signature")) + "=" + signature
	if fragment != "" {
		signedURL += "#" + fragment
	}
	return signedURL, nil
}

// presignedSignature signs a presigned URL: only the host header is signed,
// there is no date header, and the body is the UNSIGNED-PAYLOAD constant.
func (config EscherConfig) presignedSignature(method, path string, query EscherRequestQuery, host string) string {
	if method == "" {
		method = "GET"
	}
	canonicalizedRequest := strings.ToUpper(method) + "\n" +
		canonicalizePath(path) + "\n" +
		canonicalizeQuery(query) + "\n" +
		"host:" + normalizeHeaderValue(host) + "\n" +
		"\n" +
		"host" + "\n" +
		config.computeDigest(presignedBody)
	return config.calculateSignature(config.stringToSign(canonicalizedRequest), config.calculateSigningKey())
}

func (config EscherConfig) queryKey(name string) string {
	vendorKey := config.VendorKey
	if vendorKey == "" {
		vendorKey = "Escher"
	}
	return "X-" + vendorKey + "-" + name
}
