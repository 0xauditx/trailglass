package inspect

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

const defaultPeek = 16 << 10

// RequestSignals never holds the URL, cursor, query text, or body.
type RequestSignals struct {
	PaginationStep       string
	PageSize             int
	GraphQLIntrospection bool
	GraphQLAliases       int
}

func InspectRequest(r *http.Request, maxBodyBytes int) RequestSignals {
	return InspectRequestWithPaths(r, maxBodyBytes, nil)
}

// InspectRequestWithPaths also accepts exact deployment-specific GraphQL paths.
func InspectRequestWithPaths(r *http.Request, maxBodyBytes int, paths []string) RequestSignals {
	var out RequestSignals
	if r == nil || r.URL == nil {
		return out
	}
	query := r.URL.Query()
	step := url.Values{}
	for _, k := range []string{"page", "offset", "cursor", "after", "limit", "per_page", "page_size"} {
		if values := query[k]; len(values) > 0 {
			step[k] = values
		}
	}
	if len(step) > 0 {
		digest := sha256.Sum256([]byte(step.Encode()))
		out.PaginationStep = hex.EncodeToString(digest[:])
	}
	for _, key := range []string{"limit", "per_page", "page_size"} {
		for _, value := range step[key] {
			if n, err := strconv.Atoi(value); err == nil && n > out.PageSize {
				out.PageSize = n
			}
		}
	}
	if r.Method != http.MethodPost || r.Body == nil || r.Body == http.NoBody || (!strings.Contains(strings.ToLower(r.URL.Path), "graphql") && !slices.Contains(paths, r.URL.Path)) {
		return out
	}
	if enc := encoding(r.Header); enc != "" && enc != "identity" {
		return out
	}
	t := mediaType(r.Header)
	if t != "application/json" && t != "application/graphql" {
		return out
	}
	if maxBodyBytes <= 0 {
		maxBodyBytes = defaultPeek
	}
	orig := r.Body
	peeked, err := io.ReadAll(io.LimitReader(orig, int64(maxBodyBytes)))
	// Replay a transport failure as well as the prefix, even if the original
	// reader produced the error only once. Close still reaches the real body.
	var tail io.Reader = orig
	if err != nil {
		tail = &replayError{Reader: orig, err: err}
	}
	r.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(peeked), tail), Closer: orig}
	if t == "application/graphql" {
		inspectGraphQL(string(peeked), &out)
	} else {
		inspectEnvelope(peeked, &out)
	}
	return out
}

type replayBody struct {
	io.Reader
	io.Closer
}

type replayError struct {
	io.Reader
	err error
}

func (r *replayError) Read(p []byte) (int, error) {
	if r.err != nil {
		err := r.err
		r.err = nil
		return 0, err
	}
	return r.Reader.Read(p)
}

// Decode only direct query fields. A complete query may precede a truncated
// variables object. Never treat a string inside variables as executable text.
func inspectEnvelope(data []byte, out *RequestSignals) {
	d := json.NewDecoder(bytes.NewReader(data))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return
	}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return
		}
		if key == "query" {
			var q string
			if d.Decode(&q) == nil {
				inspectGraphQL(q, out)
			}
			return
		}
		var discard json.RawMessage
		if d.Decode(&discard) != nil {
			return
		}
	}
}

func nameStart(b byte) bool { return b == '_' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }

// nextToken handles GraphQL comments, normal strings and block strings in
// one pass. Text literals never contribute field names or punctuation.
func nextToken(s string) (string, string) {
	for len(s) > 0 {
		switch s[0] {
		case ' ', '\t', '\r', '\n', ',':
			s = s[1:]
			continue
		case '#':
			i := strings.IndexAny(s, "\r\n")
			if i < 0 {
				return "", ""
			}
			s = s[i:]
			continue
		case '"':
			quote := "\""
			if strings.HasPrefix(s, `"""`) {
				quote = `"""`
			}
			s = s[len(quote):]
			for len(s) > 0 {
				if strings.HasPrefix(s, quote) {
					return quote, s[len(quote):]
				}
				if s[0] == '\\' && len(s) > 1 {
					s = s[1:]
				}
				s = s[1:]
			}
			return quote, ""
		}
		n := 1
		if nameStart(s[0]) {
			for n < len(s) && (nameStart(s[n]) || s[n] >= '0' && s[n] <= '9') {
				n++
			}
		}
		return s[:n], s[n:]
	}
	return "", ""
}

func inspectGraphQL(s string, out *RequestSignals) {
	braces, parens := 0, 0
	var prev, prev2, prev3 string
	for len(s) > 0 {
		tok, rest := nextToken(s)
		if tok == "" {
			return
		}
		s = rest
		switch tok {
		case "(":
			if parens == 0 && braces > 0 && prev2 == ":" && prev != "" && prev3 != "" && nameStart(prev[0]) && nameStart(prev3[0]) {
				out.GraphQLAliases++
			}
			parens++
		case ")":
			if parens > 0 {
				parens--
			}
		case "{":
			if parens == 0 && braces > 0 && prev2 == ":" && prev != "" && prev3 != "" && nameStart(prev[0]) && nameStart(prev3[0]) {
				out.GraphQLAliases++
			}
			braces++
		case "}":
			if braces > 0 {
				braces--
			}
		case "__schema", "__type":
			if braces > 0 && parens == 0 && prev != "@" {
				next, _ := nextToken(s)
				if next != ":" {
					out.GraphQLIntrospection = true
				}
			}
		}
		prev3, prev2, prev = prev2, prev, tok
	}
}
