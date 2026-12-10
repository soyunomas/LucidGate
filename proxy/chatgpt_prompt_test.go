package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPrepareChatGPTPrompt(t *testing.T) {
	f, err := NewSubstitutionFilterWithRegex(map[string]string{"Madrid": "Barcelona"}, []RegexSubstitutionRule{
		{Pattern: `ABC-[0-9]{3}`, Replace: "[REDACTED]"},
	})
	if err != nil { t.Fatal(err) }
	f.LengthPreserved = true
	input := `{"messages":[{"id":"Madrid","author":{"role":"user"},"content":{"content_type":"text","parts":["Madrid ABC-123", "Madr\u0069d"]}},{"author":{"role":"assistant"},"content":{"parts":["Madrid"]}}],"metadata":"Madrid"}`
	for _, proto := range []int{1, 2} {
		req := httptest.NewRequest(http.MethodPost, "https://chatgpt.com/backend-api/f/conversation", strings.NewReader(input))
		req.ProtoMajor = proto
		req.Header.Set("Content-Type","application/json")
		if err := prepareH2RequestBody(req, RelayOptions{RequestSubstitutionFilter:f}); err != nil { t.Fatal(err) }
		body, err := io.ReadAll(req.Body)
		if err != nil { t.Fatal(err) }
		if !json.Valid(body) || req.ContentLength != int64(len(body)) { t.Fatal("invalid framing") }
		for _, want := range []string{`"Barcelona [REDACTED]"`, `"Barcelona"`, `"id":"Madrid"`, `"metadata":"Madrid"`, `"parts":["Madrid"]`} {
			if !strings.Contains(string(body),want) { t.Errorf("missing %s in %s",want,body) }
		}
		req.Body.Close()
	}
}

func TestChatGPTUnknownPayloadRejected(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost,"https://chatgpt.com/backend-api/conversation",strings.NewReader(`{"unexpected":"Madrid"}`))
	req.Header.Set("Content-Type","application/json")
	handled,err := prepareChatGPTPrompt(req,RelayOptions{RequestSubstitutionFilter:NewSubstitutionFilter(map[string]string{"Madrid":"Barcelona"})})
	if !handled || err == nil { t.Fatal("unknown payload must be rejected") }
}
