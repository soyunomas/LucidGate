package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
)

const maxChatGPTPromptBytes = 4 << 20

// prepareChatGPTPrompt applies existing rules to decoded user text only.
// Do not rewrite session tokens, IDs, JSON syntax or other protocol fields.
// Scope and policy bypasses are honored. The known conversation endpoints
// are deliberately narrow; new endpoint schemas need explicit coverage.
func prepareChatGPTPrompt(req *http.Request, opts RelayOptions) (bool, error) {
	if req == nil || req.URL == nil || req.Method != http.MethodPost ||
		requestBypassFilters(req) || !opts.RequestSubstitutionFilter.HasRules() {
		return false, nil
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	host = strings.ToLower(host)
	// Browser HTTPS requests normally omit the default port.
	host = strings.TrimSuffix(host, ":443")
	if host != "chatgpt.com" && host != "chat.openai.com" {
		return false, nil
	}
	switch req.URL.Path {
	case "/backend-api/conversation", "/backend-api/f/conversation",
		"/backend-anon/conversation", "/backend-anon/f/conversation":
	default:
		return false, nil
	}
	if req.Body == nil || req.Body == http.NoBody {
		return true, nil
	}
	mt, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		return true, errors.New("unsupported ChatGPT conversation content type")
	}
	if ce := normalizeContentEncoding(req.Header.Get("Content-Encoding")); ce != "" && ce != "identity" {
		return true, errors.New("unsupported ChatGPT conversation content encoding")
	}
	if req.ContentLength > maxChatGPTPromptBytes {
		return true, errors.New("ChatGPT conversation body exceeds limit")
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, maxChatGPTPromptBytes+1))
	if err != nil {
		return true, errors.New("could not read ChatGPT conversation body")
	}
	if len(raw) > maxChatGPTPromptBytes {
		return true, errors.New("ChatGPT conversation body exceeds limit")
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(raw, &root); err != nil || root == nil {
		return true, errors.New("invalid ChatGPT conversation JSON")
	}
	// Reuse the compiled patterns, but allow exact replacement lengths now
	// that the entire bounded JSON request can be reframed before sending.
	filter := *opts.RequestSubstitutionFilter
	filter.LengthPreserved = false
	engine := filter.NewFilter().(*multiSubstitutionStreamFilter)
	changed := false
	if data, ok := root["messages"]; ok {
		var messages []json.RawMessage
		if err := json.Unmarshal(data, &messages); err != nil {
			return true, errors.New("unsupported ChatGPT messages")
		}
		for i, data := range messages {
			var msg map[string]json.RawMessage
			if err := json.Unmarshal(data, &msg); err != nil || msg == nil {
				return true, errors.New("invalid ChatGPT message")
			}
			var author struct { Role string `json:"role"` }
			if data, ok := msg["author"]; ok {
				if err := json.Unmarshal(data, &author); err != nil {
					return true, errors.New("invalid ChatGPT message author")
				}
			}
			if author.Role != "user" {
				continue
			}
			var content map[string]json.RawMessage
			if err := json.Unmarshal(msg["content"], &content); err != nil || content == nil {
				return true, errors.New("unsupported ChatGPT user content")
			}
			var parts []json.RawMessage
			if err := json.Unmarshal(content["parts"], &parts); err != nil {
				return true, errors.New("unsupported ChatGPT user content parts")
			}
			partChanged := false
			for j, part := range parts {
				// Non-string parts can represent attachments; leave them
				// untouched. They are outside this text-only protection.
				if len(part) == 0 || part[0] != '"' {
					continue
				}
				var value string
				if err := json.Unmarshal(part, &value); err != nil {
					return true, errors.New("invalid ChatGPT text part")
				}
				out := engine.applyRules([]byte(value))
				if engine.matchedError != nil {
					return true, engine.matchedError
				}
				if !bytes.Equal(out, []byte(value)) {
					parts[j], _ = json.Marshal(string(out))
					partChanged = true
				}
			}
			if partChanged {
				content["parts"], _ = json.Marshal(parts)
				msg["content"], _ = json.Marshal(content)
				messages[i], _ = json.Marshal(msg)
				changed = true
			}
		}
		if changed {
			root["messages"], _ = json.Marshal(messages)
		}
	} else {
		return true, errors.New("unsupported ChatGPT conversation schema")
	}
	if changed {
		raw, err = json.Marshal(root)
		if err != nil || len(raw) > maxChatGPTPromptBytes {
			return true, errors.New("could not serialize ChatGPT conversation")
		}
	}
	if len(req.Trailer) != 0 {
		return true, errors.New("unsupported ChatGPT conversation trailers")
	}
	_ = req.Body.Close()
	req.Body = io.NopCloser(bytes.NewReader(raw))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(raw)), nil }
	req.ContentLength = int64(len(raw))
	req.TransferEncoding = nil
	req.Header.Del("Content-Length")
	req.Header.Del("Transfer-Encoding")
	return true, nil
}
