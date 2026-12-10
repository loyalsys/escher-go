package escher

import (
	"crypto/hmac"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	escherDateFormat = "20060102T150405Z"
	clockSkew        = 300 * time.Second
)

var credentialPattern = `([A-Za-z0-9\-_]+)/([0-9]{8})/([A-Za-z0-9\-_ /]+)`

var acceptedMethods = map[string]bool{
	"OPTIONS": true, "GET": true, "HEAD": true, "POST": true, "PUT": true,
	"DELETE": true, "TRACE": true, "PATCH": true, "CONNECT": true,
}

// Validate authenticates a signed request, either by its auth header or as a
// presigned URL, and returns the access key id it was signed with.
// config.Date is used as the current time (Escher() sets it to now).
// The host header, and for header auth the date header, must always be signed;
// mandatorySignedHeaders can require more.
func (config EscherConfig) Validate(request EscherRequest, keyDB KeyDB, mandatorySignedHeaders []string) (string, error) {
	if u, err := url.Parse(request.Url); err != nil {
		return "", err
	} else if u.Scheme != "" {
		return "", errors.New("The request url shouldn't contains http or https")
	}

	host, ok := getHeader("host", request.Headers)
	if !ok {
		return "", errors.New("The host header is missing")
	}

	parsed := parsePathQuery(request.Url)
	_, hasSignatureParam := getQueryValue(config.queryKey("Signature"), parsed.Query)
	isPresigned := hasSignatureParam && strings.ToUpper(request.Method) == "GET"

	var auth authParts
	var err error
	if isPresigned {
		auth, err = config.authPartsFromQuery(parsed.Query)
	} else {
		auth, err = config.authPartsFromHeaders(request.Headers)
	}
	if err != nil {
		return "", err
	}

	secret, err := keyDB.GetSecret(auth.accessKeyId)
	if err != nil {
		return "", errors.New("Invalid API key")
	}

	mandatory := append([]string{"host"}, mandatorySignedHeaders...)
	if !isPresigned {
		mandatory = append(mandatory, config.DateHeaderName)
	}
	for _, header := range mandatory {
		if !sliceContainsCaseInsensitive(header, auth.signedHeaders) {
			return "", errors.New("The " + strings.ToLower(header) + " header is not signed")
		}
	}

	if !hmac.Equal([]byte(auth.credentialScope), []byte(config.CredentialScope)) {
		return "", errors.New("The credential scope is invalid")
	}

	if auth.hashAlgo != "SHA256" && auth.hashAlgo != "SHA512" {
		return "", errors.New("Only SHA256 and SHA512 hash algorithms are allowed")
	}

	if auth.shortDate != auth.date.UTC().Format("20060102") {
		return "", errors.New("The credential date does not match with the request date")
	}

	now := config.currentTime()
	if !now.After(auth.date.Add(-clockSkew)) || !now.Before(auth.date.Add(auth.expires+clockSkew)) {
		return "", errors.New("The request date is not within the accepted time range")
	}

	// The credential date must also be the validator's current day. Kept for
	// compatibility with github.com/EscherAuth/escher, which our services used:
	// near midnight this rejects requests that are otherwise within clockSkew.
	if auth.shortDate != now.UTC().Format("20060102") {
		return "", errors.New("Invalid date in authorization header, it should equal with date header")
	}

	method := strings.ToUpper(request.Method)
	if !acceptedMethods[method] {
		return "", errors.New("The request method is invalid")
	}
	if method == "POST" && request.Body == "" {
		return "", errors.New("The request body shouldn't be empty if the request method is POST")
	}

	if isPresigned && (len(auth.signedHeaders) != 1 || !strings.EqualFold(auth.signedHeaders[0], "host")) {
		return "", errors.New("The host header is not signed")
	}

	signer := config
	signer.HashAlgo = auth.hashAlgo
	signer.AccessKeyId = auth.accessKeyId
	signer.ApiSecret = secret
	signer.Date = auth.date.UTC().Format(escherDateFormat)

	var expected string
	if isPresigned {
		query := removeQueryKey(config.queryKey("Signature"), parsed.Query)
		expected = signer.presignedSignature(request.Method, parsed.Path, query, host)
	} else {
		expected = signer.calculateSignature(signer.GetStringToSign(request, auth.signedHeaders), signer.calculateSigningKey())
	}
	if !hmac.Equal([]byte(expected), []byte(auth.signature)) {
		return "", errors.New("The signatures do not match")
	}

	return auth.accessKeyId, nil
}

type authParts struct {
	hashAlgo        string
	accessKeyId     string
	shortDate       string
	credentialScope string
	signedHeaders   []string
	signature       string
	date            time.Time
	expires         time.Duration
}

func (config EscherConfig) authPartsFromHeaders(headers EscherRequestHeaders) (authParts, error) {
	authHeader, ok := getHeader(config.AuthHeaderName, headers)
	if !ok {
		return authParts{}, errors.New("The authorization header is missing")
	}
	rawDate, ok := getHeader(config.DateHeaderName, headers)
	if !ok {
		return authParts{}, errors.New("The date header is missing")
	}

	var date time.Time
	var err error
	if strings.ToLower(config.DateHeaderName) == "date" {
		date, err = http.ParseTime(rawDate)
	} else {
		date, err = time.Parse(escherDateFormat, rawDate)
	}
	if err != nil {
		return authParts{}, errors.New("Could not parse date header")
	}

	m := regexp.MustCompile(`^` + regexp.QuoteMeta(config.AlgoPrefix) + `-HMAC-([A-Za-z0-9,]+)` +
		` Credential=` + credentialPattern +
		`, SignedHeaders=([A-Za-z\-;]+)` +
		`, Signature=([0-9a-f]+)$`).FindStringSubmatch(authHeader)
	if m == nil {
		return authParts{}, errors.New("Could not parse auth header")
	}

	return authParts{
		hashAlgo:        m[1],
		accessKeyId:     m[2],
		shortDate:       m[3],
		credentialScope: m[4],
		signedHeaders:   strings.Split(m[5], ";"),
		signature:       m[6],
		date:            date,
	}, nil
}

func (config EscherConfig) authPartsFromQuery(query EscherRequestQuery) (authParts, error) {
	invalid := errors.New("Could not parse auth header")
	param := func(name string) string {
		value, _ := getQueryValue(config.queryKey(name), query)
		return value
	}

	algo := regexp.MustCompile(`^` + regexp.QuoteMeta(config.AlgoPrefix) + `-HMAC-([A-Za-z0-9,]+)$`).FindStringSubmatch(param("Algorithm"))
	credentials := regexp.MustCompile(`^` + credentialPattern + `$`).FindStringSubmatch(param("Credentials"))
	date, dateErr := time.Parse(escherDateFormat, param("Date"))
	expires, expiresErr := strconv.Atoi(param("Expires"))
	signedHeaders := param("SignedHeaders")
	if algo == nil || credentials == nil || dateErr != nil || expiresErr != nil || expires < 0 || signedHeaders == "" {
		return authParts{}, invalid
	}

	return authParts{
		hashAlgo:        algo[1],
		accessKeyId:     credentials[1],
		shortDate:       credentials[2],
		credentialScope: credentials[3],
		signedHeaders:   strings.Split(signedHeaders, ";"),
		signature:       param("Signature"),
		date:            date,
		expires:         time.Duration(expires) * time.Second,
	}, nil
}

func (config EscherConfig) currentTime() time.Time {
	if t, err := time.Parse(escherDateFormat, config.Date); err == nil {
		return t
	}
	return time.Now().UTC()
}

func getHeader(name string, headers EscherRequestHeaders) (string, bool) {
	for _, header := range headers {
		if strings.EqualFold(header[0], name) {
			return header[1], true
		}
	}
	return "", false
}

func getQueryValue(key string, query EscherRequestQuery) (string, bool) {
	for _, kv := range query {
		if kv[0] == key {
			return kv[1], true
		}
	}
	return "", false
}

func removeQueryKey(key string, query EscherRequestQuery) EscherRequestQuery {
	var kept EscherRequestQuery
	for _, kv := range query {
		if kv[0] != key {
			kept = append(kept, kv)
		}
	}
	return kept
}
