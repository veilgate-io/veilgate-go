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

	SID     string
	Keys    veilgate.Keys
	Counter uint64
}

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
	if sid != "" {
		req.Header.Set(veilgate.SessionHeader, sid)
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

// Hello performs the handshake. On 200 the client holds a session; any other status is
// returned untouched.
func (c *Client) Hello() (*Response, error) {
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
	body, _ := json.Marshal(map[string]any{"v": 1, "suites": ids, "pk": base64.StdEncoding.EncodeToString(pk)})
	res, err := c.post(c.base()+"/hello", "application/json", body, "")
	if err != nil || res.Status != http.StatusOK {
		return res, err
	}
	if got, _ := res.JSON["suite"].(string); got != suite.ID {
		return res, fmt.Errorf("server chose %q, offered %q", got, suite.ID)
	}
	ctText, _ := res.JSON["ct"].(string)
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
	c.SID, _ = res.JSON["sid"].(string)
	c.Counter = 0
	return res, nil
}

// Message is the plaintext of a request record.
type Message struct {
	M string            `json:"m,omitempty"`
	P string            `json:"p"`
	B any               `json:"b,omitempty"`
	H map[string]string `json:"h,omitempty"`
}

// Seal builds the next request record and returns its counter.
func (c *Client) Seal(msg any) (counter uint64, record []byte, err error) {
	plain, err := json.Marshal(msg)
	if err != nil {
		return 0, nil, err
	}
	c.Counter++
	record, err = veilgate.SealRecord(c.Keys.C2S, c.Counter, veilgate.RequestAAD(), plain)
	return c.Counter, record, err
}

// Post sends a record to /call and returns the raw answer.
func (c *Client) Post(record []byte) (*Response, error) {
	return c.post(c.base()+"/call", "application/octet-stream", record, c.SID)
}

// Inner is the decrypted response of a call.
type Inner struct {
	Status int             `json:"s"`
	Body   json.RawMessage `json:"b"`
	Outer  *Response       `json:"-"`
}

// Open decrypts a response record bound to the given request counter.
func (c *Client) Open(requestCounter uint64, record []byte) (*Inner, error) {
	_, plain, err := veilgate.OpenRecord(c.Keys.S2C, veilgate.ResponseAAD(requestCounter), record)
	if err != nil {
		return nil, err
	}
	in := &Inner{}
	return in, json.Unmarshal(plain, in)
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
