// Package kryptalogs provides a Go SDK for sending end-to-end encrypted logs
// to a KryptaLogs server using hybrid encryption (ECDH P-256 + HKDF-SHA256 + AES-256-GCM).
package kryptalogs

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Client sends encrypted logs to a KryptaLogs server.
type Client struct {
	URL        string
	APIKey     string
	Source     string
	BatchSize  int
	Timeout    time.Duration
	httpClient *http.Client
	publicKey  []byte
}

// NewClient creates a new KryptaLogs client.
func NewClient(url, apiKey string, opts ...Option) *Client {
	c := &Client{
		URL:       url,
		APIKey:    apiKey,
		Source:    "go-sdk",
		BatchSize: 500,
		Timeout:   30 * time.Second,
	}
	for _, opt := range opts {
		opt(c)
	}
	c.httpClient = &http.Client{Timeout: c.Timeout}
	return c
}

// Option configures a Client.
type Option func(*Client)

// WithSource sets the default source label.
func WithSource(source string) Option {
	return func(c *Client) { c.Source = source }
}

// WithBatchSize sets the max logs per batch request.
func WithBatchSize(size int) Option {
	return func(c *Client) { c.BatchSize = size }
}

// WithTimeout sets the HTTP request timeout.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) { c.Timeout = d }
}

func (c *Client) ensurePublicKey() ([]byte, error) {
	if c.publicKey == nil {
		key, err := c.FetchPublicKey()
		if err != nil {
			return nil, err
		}
		c.publicKey = key
	}
	return c.publicKey, nil
}

func (c *Client) doRequest(method, path string, body any) (*http.Response, error) {
	var bodyReader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, c.URL+path, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.httpClient.Do(req)
}

// FetchPublicKey retrieves the user's ECDH public key from the server.
func (c *Client) FetchPublicKey() ([]byte, error) {
	resp, err := c.doRequest("GET", "/api/v1/keys/public", nil)
	if err != nil {
		return nil, fmt.Errorf("fetch public key: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("no public key found — set up encryption in Settings first")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch public key: HTTP %d", resp.StatusCode)
	}

	var keyData struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&keyData); err != nil {
		return nil, fmt.Errorf("decode public key response: %w", err)
	}

	pubKey, err := base64.StdEncoding.DecodeString(keyData.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("decode public key base64: %w", err)
	}
	c.publicKey = pubKey
	return pubKey, nil
}

type logPayload struct {
	Source             string `json:"source"`
	Level              string `json:"level"`
	Timestamp          string `json:"timestamp"`
	Ciphertext         string `json:"ciphertext"`
	IV                 string `json:"iv"`
	EphemeralPublicKey string `json:"ephemeral_public_key"`
}

// Send sends a single encrypted log entry.
func (c *Client) Send(message, level, source string) error {
	pubKey, err := c.ensurePublicKey()
	if err != nil {
		return err
	}

	encrypted, err := HybridEncrypt(pubKey, message)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}

	src := source
	if src == "" {
		src = c.Source
	}

	payload := logPayload{
		Source:             src,
		Level:              level,
		Timestamp:          time.Now().UTC().Format(time.RFC3339Nano),
		Ciphertext:         encrypted.Ciphertext,
		IV:                 encrypted.IV,
		EphemeralPublicKey: encrypted.EphemeralPublicKey,
	}

	resp, err := c.doRequest("POST", "/api/v1/logs", payload)
	if err != nil {
		return fmt.Errorf("send log: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("send log: HTTP %d: %s", resp.StatusCode, body)
	}
	return nil
}

// SendBatch sends multiple messages using the batch API, splitting into chunks of BatchSize.
func (c *Client) SendBatch(messages []string, level, source string) (int, error) {
	pubKey, err := c.ensurePublicKey()
	if err != nil {
		return 0, err
	}

	src := source
	if src == "" {
		src = c.Source
	}

	total := 0
	for i := 0; i < len(messages); i += c.BatchSize {
		end := i + c.BatchSize
		if end > len(messages) {
			end = len(messages)
		}
		batch := messages[i:end]

		logs := make([]logPayload, 0, len(batch))
		for _, msg := range batch {
			encrypted, err := HybridEncrypt(pubKey, msg)
			if err != nil {
				return total, fmt.Errorf("encrypt: %w", err)
			}
			logs = append(logs, logPayload{
				Source:             src,
				Level:              level,
				Timestamp:          time.Now().UTC().Format(time.RFC3339Nano),
				Ciphertext:         encrypted.Ciphertext,
				IV:                 encrypted.IV,
				EphemeralPublicKey: encrypted.EphemeralPublicKey,
			})
		}

		resp, err := c.doRequest("POST", "/api/v1/logs/batch", map[string]any{"logs": logs})
		if err != nil {
			return total, fmt.Errorf("send batch: %w", err)
		}

		var result struct {
			Count int `json:"count"`
		}
		json.NewDecoder(resp.Body).Decode(&result)
		resp.Body.Close()

		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
			return total, fmt.Errorf("send batch: HTTP %d", resp.StatusCode)
		}
		total += result.Count
	}

	return total, nil
}
