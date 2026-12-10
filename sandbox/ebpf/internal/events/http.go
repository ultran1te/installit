package events

import (
	"bytes"
	"strconv"
	"strings"
)

// HTTPRequestSummary represents a parsed HTTP/1.1 request extracted from decrypted TLS plaintext.
type HTTPRequestSummary struct {
	Method  string
	Target  string
	Version string
	Host    string
	Headers map[string]string
	Body    string
}

// HTTPResponseSummary represents a parsed HTTP/1.1 response extracted from decrypted TLS plaintext.
type HTTPResponseSummary struct {
	Version    string
	StatusCode int
	StatusText string
	Headers    map[string]string
}

var httpMethods = map[string]struct{}{
	"GET":     {},
	"POST":    {},
	"PUT":     {},
	"PATCH":   {},
	"DELETE":  {},
	"HEAD":    {},
	"OPTIONS": {},
	"CONNECT": {},
	"TRACE":   {},
}

// ParseHTTP1Request inspects a decrypted TLS write payload and returns an HTTPRequestSummary
// if the buffer begins with a valid HTTP/1.x request line. Returns (nil, false) otherwise.
func ParseHTTP1Request(payload []byte) (*HTTPRequestSummary, bool) {
	if len(payload) < 14 {
		return nil, false
	}
	lineEnd := bytes.IndexByte(payload, '\n')
	if lineEnd <= 0 {
		return nil, false
	}

	firstLine := strings.TrimRight(string(payload[:lineEnd]), "\r")
	parts := strings.SplitN(firstLine, " ", 3)
	if len(parts) != 3 {
		return nil, false
	}

	method, target, version := parts[0], parts[1], parts[2]
	if _, ok := httpMethods[method]; !ok {
		return nil, false
	}
	if !strings.HasPrefix(version, "HTTP/1.") {
		return nil, false
	}
	if target == "" {
		return nil, false
	}

	rest := payload[lineEnd+1:]
	headerBlock, bodyBytes := splitHeaderBody(rest)
	headers := parseHeaders(headerBlock)

	return &HTTPRequestSummary{
		Method:  method,
		Target:  target,
		Version: version,
		Host:    headers["host"],
		Headers: headers,
		Body:    string(bodyBytes),
	}, true
}

// ParseHTTP1Response inspects a decrypted TLS read payload and returns an HTTPResponseSummary
// if the buffer begins with an HTTP/1.x status line. Returns (nil, false) otherwise.
func ParseHTTP1Response(payload []byte) (*HTTPResponseSummary, bool) {
	if len(payload) < 12 || !bytes.HasPrefix(payload, []byte("HTTP/1.")) {
		return nil, false
	}
	lineEnd := bytes.IndexByte(payload, '\n')
	if lineEnd <= 0 {
		return nil, false
	}

	firstLine := strings.TrimRight(string(payload[:lineEnd]), "\r")
	parts := strings.SplitN(firstLine, " ", 3)
	if len(parts) < 2 {
		return nil, false
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil || code < 100 || code > 599 {
		return nil, false
	}
	statusText := ""
	if len(parts) == 3 {
		statusText = parts[2]
	}

	headerBlock, _ := splitHeaderBody(payload[lineEnd+1:])
	headers := parseHeaders(headerBlock)

	return &HTTPResponseSummary{
		Version:    parts[0],
		StatusCode: code,
		StatusText: statusText,
		Headers:    headers,
	}, true
}

// URL constructs a full https:// URL when Host is present, or returns Target.
func (r *HTTPRequestSummary) URL() string {
	if r == nil {
		return ""
	}
	if strings.HasPrefix(r.Target, "http://") || strings.HasPrefix(r.Target, "https://") {
		return r.Target
	}
	if r.Host == "" {
		return r.Target
	}
	if strings.HasPrefix(r.Target, "/") {
		return "https://" + r.Host + r.Target
	}
	return "https://" + r.Host + "/" + r.Target
}

func splitHeaderBody(rest []byte) (headersPart []byte, bodyPart []byte) {
	if idx := bytes.Index(rest, []byte("\r\n\r\n")); idx >= 0 {
		return rest[:idx], rest[idx+4:]
	}
	if idx := bytes.Index(rest, []byte("\n\n")); idx >= 0 {
		return rest[:idx], rest[idx+2:]
	}
	return rest, nil
}

func parseHeaders(block []byte) map[string]string {
	headers := make(map[string]string)
	for _, rawLine := range bytes.Split(block, []byte{'\n'}) {
		line := strings.TrimRight(string(rawLine), "\r")
		if line == "" {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:colon]))
		v := strings.TrimSpace(line[colon+1:])
		if k != "" {
			headers[k] = v
		}
	}
	return headers
}
