// Package testclient is a minimal Veilgate client used by the tests of this module. It follows
// SPEC §4 and §5 the way @veilgate-io/client does, without retries or renegotiation, so tests can
// observe every status code.
package testclient

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	veilgate "github.com/veilgate-io/veilgate-go"
)

// Client talks to one tunnel endpoint.
type Client struct {
	BaseURL  string // e.g. the httptest server URL
	BasePath string // default "/pq"
	Token    string
	Suites   []string // preference order; default hybrid-768
	Origin   string   // sent as the Origin header when set
	HTTP     *http.Client

	// Wire-naming profile. Each empty field uses the protocol default, so the zero Client talks to
	// a default-configured server.
	OpenPath      string // open segment appended to BasePath; default "/open"
	CallPath      string // call segment appended to BasePath; default "/call"
	SessionHeader string // session header name; empty: the session id leads the call body
	Fields        veilgate.Fields

	// OpenRequest and OpenResponse are the last handshake as it crossed the wire.
	OpenRequest  []byte
	OpenResponse []byte

	SID     string
	Keys    veilgate.Keys
	Counter uint64
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func (c *Client) fields() veilgate.Fields {
	return veilgate.Fields{
		V:      orDefault(c.Fields.V, "v"),
		Suites: orDefault(c.Fields.Suites, "suites"),
		Suite:  orDefault(c.Fields.Suite, "suite"),
		Pk:     orDefault(c.Fields.Pk, "pk"),
		Sid:    orDefault(c.Fields.Sid, "sid"),
		Ct:     orDefault(c.Fields.Ct, "ct"),
	}
}

func (c *Client) openURL() string { return c.base() + orDefault(c.OpenPath, "/open") }
func (c *Client) callURL() string { return c.base() + orDefault(c.CallPath, "/call") }

// Response is a plaintext HTTP answer of a tunnel endpoint.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
	JSON   map[string]any // set when the body is a JSON object
}

func (c *Client) base() string {
	if c.BasePath == "" {
		return c.BaseURL + "/pq"
	}
	return c.BaseURL + c.BasePath
}

func (c *Client) post(url, contentType string, body []byte, sid string) (*Response, error) {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	if sid != "" && c.SessionHeader != "" {
		req.Header.Set(c.SessionHeader, sid)
	}
	if c.Origin != "" {
		req.Header.Set("Origin", c.Origin)
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	res, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	out := &Response{Status: res.StatusCode, Header: res.Header}
	if out.Body, err = io.ReadAll(res.Body); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(out.Body, &out.JSON)
	return out, nil
}

// Hello performs the handshake. On 200 the client holds a session. The answer of a 200 or a 426
// is opened from its envelope into JSON; any other status is returned untouched.
func (c *Client) Hello() (*Response, error) { return c.HelloWith(nil) }

// HelloWith is Hello with members of the request replaced or added (a nil value removes one).
func (c *Client) HelloWith(override map[string]any) (*Response, error) {
	ids := c.Suites
	if len(ids) == 0 {
		ids = []string{veilgate.SuiteHybrid768}
	}
	suite := veilgate.SuiteByID(ids[0])
	if suite == nil {
		return nil, fmt.Errorf("unknown suite %q", ids[0])
	}
	kp, err := suite.GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	pk := kp.PublicKey()
	f := c.fields()
	request := map[string]any{f.V: veilgate.Version, f.Suites: ids, f.Pk: base64.StdEncoding.EncodeToString(pk)}
	for k, v := range override {
		if v == nil {
			delete(request, k)
		} else {
			request[k] = v
		}
	}
	body, _ := json.Marshal(request)
	envelope, err := veilgate.DeriveEnvelopeKeys(c.Token)
	if err != nil {
		return nil, err
	}
	if c.OpenRequest, err = veilgate.SealEnvelope(envelope.C2S, veilgate.EnvelopeRequestAAD(), body); err != nil {
		return nil, err
	}
	res, err := c.post(c.openURL(), "application/octet-stream", c.OpenRequest, "")
	if err != nil {
		return res, err
	}
	c.OpenResponse = res.Body
	if res.Status == http.StatusOK || res.Status == http.StatusUpgradeRequired {
		plain, err := veilgate.OpenEnvelope(envelope.S2C, veilgate.EnvelopeResponseAAD(c.OpenRequest), res.Body)
		if err != nil {
			return res, fmt.Errorf("handshake answer does not open: %w", err)
		}
		res.JSON = nil
		if err := json.Unmarshal(plain, &res.JSON); err != nil {
			return res, err
		}
	}
	if res.Status != http.StatusOK {
		return res, nil
	}
	if got, _ := res.JSON[f.Suite].(string); got != suite.ID {
		return res, fmt.Errorf("server chose %q, offered %q", got, suite.ID)
	}
	ctText, _ := res.JSON[f.Ct].(string)
	ct, err := base64.StdEncoding.DecodeString(ctText)
	if err != nil {
		return res, err
	}
	shared, err := kp.Decapsulate(ct)
	if err != nil {
		return res, err
	}
	if c.Keys, err = veilgate.DeriveKeys(suite, shared, c.Token, pk, ct); err != nil {
		return res, err
	}
	c.SID, _ = res.JSON[f.Sid].(string)
	c.Counter = 0
	return res, nil
}

// Message is the plaintext of a request record.
type Message struct {
	M string            `json:"m,omitempty"`
	P string            `json:"p"`
	B any               `json:"b,omitempty"`
	H map[string]string `json:"h,omitempty"`
	Z int               `json:"z,omitempty"` // 1: the response may come compressed
	// Raw is a body sent as bytes behind the JSON head instead of as the b member.
	Raw []byte `json:"-"`
}

// Seal builds the next request record and returns its counter.
func (c *Client) Seal(msg any) (counter uint64, record []byte, err error) {
	plain, err := json.Marshal(msg)
	if err != nil {
		return 0, nil, err
	}
	if m, ok := msg.(Message); ok && m.Raw != nil {
		plain = veilgate.Frame(plain, m.Raw)
	}
	c.Counter++
	record, err = veilgate.SealRecord(c.Keys.C2S, c.Counter, veilgate.RequestAAD(), plain)
	return c.Counter, record, err
}

// Post sends a record to /call and returns the raw answer.
func (c *Client) Post(record []byte) (*Response, error) {
	if c.SessionHeader == "" {
		// No session header: the session id leads the body.
		sid, err := base64.RawURLEncoding.DecodeString(c.SID)
		if err != nil {
			return nil, err
		}
		record = append(sid, record...)
	}
	return c.post(c.callURL(), "application/octet-stream", record, c.SID)
}

// Inner is the decrypted response of a call.
type Inner struct {
	Status int             `json:"s"`
	Body   json.RawMessage `json:"b"`
	// Headers are the application's response headers carried in the record: lower-case name to a
	// string, or to an array when the header was sent more than once.
	Headers map[string]any `json:"h"`
	Outer   *Response      `json:"-"`
	// Raw is a body that came as bytes (a file, an image); nil when it came as a JSON value.
	Raw []byte `json:"-"`
}

// Open decrypts a response record bound to the given request counter.
func (c *Client) Open(requestCounter uint64, record []byte) (*Inner, error) {
	_, plain, err := veilgate.OpenRecord(c.Keys.S2C, veilgate.ResponseAAD(requestCounter), record)
	if err != nil {
		return nil, err
	}
	if plain, err = veilgate.Inflate(plain); err != nil {
		return nil, err
	}
	head, raw, err := veilgate.Unframe(plain)
	if err != nil {
		return nil, err
	}
	in := &Inner{Raw: raw}
	return in, json.Unmarshal(head, in)
}

// Call sends one request through the tunnel. A plaintext error answer (401, 409, 429 ...) is
// reported as *StatusError.
func (c *Client) Call(msg Message) (*Inner, error) {
	counter, record, err := c.Seal(msg)
	if err != nil {
		return nil, err
	}
	res, err := c.Post(record)
	if err != nil {
		return nil, err
	}
	if res.Status != http.StatusOK {
		return nil, &StatusError{Response: res}
	}
	in, err := c.Open(counter, res.Body)
	if err != nil {
		return nil, err
	}
	in.Outer = res
	return in, nil
}

// StatusError is a plaintext error answer of /call.
type StatusError struct{ Response *Response }

func (e *StatusError) Error() string {
	return fmt.Sprintf("veilgate: %d %v", e.Response.Status, e.Response.JSON["error"])
}
