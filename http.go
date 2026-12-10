package escher

import (
	"bytes"
	"io"
	"net/http"
	"strings"
)

// RequestFromHTTP converts an *http.Request to an EscherRequest. The body is
// read and put back, so r can still be used afterwards. A Host header is added
// from r.Host when it is not among the headers (Go keeps it separately).
func RequestFromHTTP(r *http.Request) (EscherRequest, error) {
	var body []byte
	if r.Body != nil {
		var err error
		body, err = io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil {
			return EscherRequest{}, err
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
	}

	var headers EscherRequestHeaders
	for name, values := range r.Header {
		for _, value := range values {
			headers = append(headers, [2]string{name, value})
		}
	}
	if !hasHeader("host", headers) {
		host := r.Host
		if host == "" && r.URL != nil {
			host = r.URL.Host
		}
		headers = append(headers, [2]string{"Host", host})
	}

	return EscherRequest{
		Method:  r.Method,
		Url:     r.URL.RequestURI(),
		Headers: headers,
		Body:    string(body),
	}, nil
}

// ApplyTo sets the headers of a signed EscherRequest on r, replacing any
// existing values of those headers (e.g. a stale auth header). Headers with
// several values keep all of them. The Host header is skipped, Go sends
// r.Host instead.
func (request EscherRequest) ApplyTo(r *http.Request) {
	values := map[string][]string{}
	for _, header := range request.Headers {
		if strings.EqualFold(header[0], "host") {
			continue
		}
		name := http.CanonicalHeaderKey(header[0])
		values[name] = append(values[name], header[1])
	}
	if r.Header == nil {
		r.Header = http.Header{}
	}
	for name, v := range values {
		r.Header[name] = v
	}
}
