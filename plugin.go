package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	sdk "github.com/getcreddy/creddy-plugin-sdk"
)

const (
	PluginName         = "replicated"
	PluginVersion      = "0.1.0"
	ReplicatedAPIBase  = "https://api.replicated.com/vendor/v3"
)

// ReplicatedPlugin implements the Creddy Plugin interface for Replicated
type ReplicatedPlugin struct {
	config *ReplicatedConfig
}

// ReplicatedConfig contains the plugin configuration
type ReplicatedConfig struct {
	// APIToken is a Replicated Vendor API token with admin permissions
	APIToken string `json:"api_token"`
	// AppID is the default application ID (optional)
	AppID string `json:"app_id,omitempty"`
}

func (p *ReplicatedPlugin) Info(ctx context.Context) (*sdk.PluginInfo, error) {
	return &sdk.PluginInfo{
		Name:             PluginName,
		Version:          PluginVersion,
		Description:      "Replicated Vendor Portal API tokens with app/channel scoping",
		MinCreddyVersion: "0.4.0",
	}, nil
}

func (p *ReplicatedPlugin) Scopes(ctx context.Context) ([]sdk.ScopeSpec, error) {
	return []sdk.ScopeSpec{
		{
			Pattern:     "replicated:*",
			Description: "Full Vendor Portal access",
			Examples:    []string{"replicated:*"},
		},
		{
			Pattern:     "replicated:<app_id>",
			Description: "Access scoped to a specific application",
			Examples:    []string{"replicated:app_abc123"},
		},
		{
			Pattern:     "replicated:<app_id>/<channel>",
			Description: "Access scoped to a specific app and channel",
			Examples:    []string{"replicated:app_abc123/Stable", "replicated:app_abc123/Beta:read"},
		},
	}, nil
}

func (p *ReplicatedPlugin) Configure(ctx context.Context, configJSON string) error {
	var config ReplicatedConfig
	if err := json.Unmarshal([]byte(configJSON), &config); err != nil {
		return fmt.Errorf("invalid config JSON: %w", err)
	}

	if config.APIToken == "" {
		return fmt.Errorf("api_token is required")
	}

	p.config = &config
	return nil
}

func (p *ReplicatedPlugin) Validate(ctx context.Context) error {
	if p.config == nil {
		return fmt.Errorf("plugin not configured")
	}

	// Test API access by listing apps
	req, err := http.NewRequestWithContext(ctx, "GET", ReplicatedAPIBase+"/apps", nil)
	if err != nil {
		return err
	}

	req.Header.Set("Authorization", p.config.APIToken)
	req.Header.Set("Accept", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to connect to Replicated: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("Replicated API error (%d): %s", resp.StatusCode, string(body))
	}

	return nil
}

func (p *ReplicatedPlugin) GetCredential(ctx context.Context, req *sdk.CredentialRequest) (*sdk.Credential, error) {
	if p.config == nil {
		return nil, fmt.Errorf("plugin not configured")
	}

	// Parse scope
	appID, channel, readOnly := p.parseScope(req.Scope)
	if appID == "" {
		appID = p.config.AppID
	}

	// Create a service account token
	tokenName := fmt.Sprintf("creddy-%s-%d", req.Agent.Name, time.Now().Unix())

	// Determine RBAC role based on scope
	role := "admin"
	if readOnly {
		role = "read"
	}

	token, tokenID, err := p.createServiceAccountToken(ctx, tokenName, appID, channel, role)
	if err != nil {
		return nil, err
	}

	expiresAt := time.Now().Add(req.TTL)

	return &sdk.Credential{
		Value:      token,
		ExpiresAt:  expiresAt,
		ExternalID: tokenID,
		Metadata: map[string]string{
			"token_name": tokenName,
			"app_id":     appID,
			"channel":    channel,
			"role":       role,
		},
	}, nil
}

func (p *ReplicatedPlugin) RevokeCredential(ctx context.Context, externalID string) error {
	if p.config == nil {
		return fmt.Errorf("plugin not configured")
	}

	return p.deleteServiceAccountToken(ctx, externalID)
}

func (p *ReplicatedPlugin) MatchScope(ctx context.Context, scope string) (bool, error) {
	return strings.HasPrefix(scope, "replicated:"), nil
}

// parseScope parses a scope like "replicated:app_id/channel:read"
func (p *ReplicatedPlugin) parseScope(scope string) (appID, channel string, readOnly bool) {
	if !strings.HasPrefix(scope, "replicated:") {
		return "", "", false
	}

	rest := strings.TrimPrefix(scope, "replicated:")

	// Check for :read suffix
	if strings.HasSuffix(rest, ":read") {
		rest = strings.TrimSuffix(rest, ":read")
		readOnly = true
	} else if strings.HasSuffix(rest, ":write") {
		rest = strings.TrimSuffix(rest, ":write")
	}

	// Wildcard
	if rest == "*" {
		return "", "", readOnly
	}

	// Parse app_id/channel
	parts := strings.SplitN(rest, "/", 2)
	appID = parts[0]
	if len(parts) > 1 {
		channel = parts[1]
	}

	return appID, channel, readOnly
}

// createServiceAccountToken creates a new service account with an API token
func (p *ReplicatedPlugin) createServiceAccountToken(ctx context.Context, name, appID, channel, role string) (string, string, error) {
	// First create the service account
	url := ReplicatedAPIBase + "/service_accounts"

	reqBody := map[string]interface{}{
		"name": name,
	}

	// Add RBAC policies if scoped to an app
	if appID != "" {
		policies := []map[string]interface{}{
			{
				"resource": map[string]interface{}{
					"kind": "app",
					"id":   appID,
				},
				"role": role,
			},
		}
		if channel != "" {
			policies = append(policies, map[string]interface{}{
				"resource": map[string]interface{}{
					"kind":   "channel",
					"app_id": appID,
					"name":   channel,
				},
				"role": role,
			})
		}
		reqBody["rbac_policies"] = policies
	}

	bodyJSON, _ := json.Marshal(reqBody)
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(bodyJSON))
	if err != nil {
		return "", "", err
	}

	req.Header.Set("Authorization", p.config.APIToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("failed to create service account: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return "", "", fmt.Errorf("Replicated API error (%d): %s", resp.StatusCode, string(body))
	}

	var result struct {
		ServiceAccount struct {
			ID    string `json:"id"`
			Token string `json:"token"`
		} `json:"service_account"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return "", "", fmt.Errorf("failed to parse response: %w", err)
	}

	return result.ServiceAccount.Token, result.ServiceAccount.ID, nil
}

// deleteServiceAccountToken deletes a service account
func (p *ReplicatedPlugin) deleteServiceAccountToken(ctx context.Context, serviceAccountID string) error {
	url := fmt.Sprintf("%s/service_accounts/%s", ReplicatedAPIBase, serviceAccountID)

	req, err := http.NewRequestWithContext(ctx, "DELETE", url, nil)
	if err != nil {
		return err
	}

	req.Header.Set("Authorization", p.config.APIToken)
	req.Header.Set("Accept", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to delete service account: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotFound {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("Replicated API error (%d): %s", resp.StatusCode, string(body))
	}

	return nil
}
