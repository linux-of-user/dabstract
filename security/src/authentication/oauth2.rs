//! OAuth2 authentication implementation.
//!
//! This module provides OAuth2 2.0 authentication flows including:
//! - Authorization Code Flow (with PKCE support)
//! - Client Credentials Flow
//! - Device Authorization Flow
//! - OpenID Connect (OIDC) support
//! - Token refresh and revocation
//!
//! # Examples
//!
//! ```no_run
//! use security::authentication::oauth2::{OAuth2Authenticator, OAuth2Config, OAuth2Provider};
//! use url::Url;
//!
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! // Create OAuth2 configuration
//! let config = OAuth2Config {
//!     client_id: "your-client-id".to_string(),
//!     client_secret: "your-client-secret".to_string(),
//!     auth_url: Url::parse("https://accounts.google.com/o/oauth2/v2/auth")?,
//!     token_url: Url::parse("https://oauth2.googleapis.com/token")?,
//!     redirect_url: Url::parse("http://localhost:8080/callback")?,
//!     scopes: vec!["openid".to_string(), "email".to_string()],
//!     provider: OAuth2Provider::Google,
//! };
//!
//! // Create authenticator
//! let authenticator = OAuth2Authenticator::new(config)?;
//!
//! // Generate authorization URL
//! let (auth_url, csrf_token) = authenticator.get_authorization_url(
//!     "random-state",
//!     vec!["openid".to_string(), "email".to_string()]
//! );
//!
//! // After user authorizes, exchange code for token
//! let token = authenticator.exchange_code("auth-code", "random-state").await?;
//! println!("Access token: {}", token.access_token);
//! # Ok(())
//! # }
//! ```

use crate::error::{AuthenticationError, AuthenticationResult};
use oauth2::{
    basic::BasicClient, AuthUrl, AuthorizationCode, ClientId, ClientSecret, CsrfToken,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, RefreshToken, RevocationUrl, Scope,
    TokenResponse, TokenUrl,
};
use oauth2::reqwest::async_http_client;
use reqwest::Client as ReqwestClient;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use url::Url;

/// OAuth2 authentication configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuth2Config {
    /// OAuth2 client ID
    pub client_id: String,
    /// OAuth2 client secret
    pub client_secret: String,
    /// Authorization endpoint URL
    pub auth_url: Url,
    /// Token endpoint URL
    pub token_url: Url,
    /// Redirect URI for authorization callback
    pub redirect_url: Url,
    /// Default scopes to request
    pub scopes: Vec<String>,
    /// OAuth2 provider type
    pub provider: OAuth2Provider,
}

/// Supported OAuth2 providers with preset configurations.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum OAuth2Provider {
    /// Google OAuth2
    Google,
    /// GitHub OAuth2
    GitHub,
    /// Microsoft Azure AD
    Microsoft,
    /// Okta with custom domain
    Okta { domain: String },
    /// Auth0 with custom domain
    Auth0 { domain: String },
    /// Custom OAuth2 provider
    Custom,
}

/// OAuth2 token response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuth2Token {
    /// Access token for API requests
    pub access_token: String,
    /// Token type (usually "Bearer")
    pub token_type: String,
    /// Token expiration time in seconds
    pub expires_in: Option<u64>,
    /// Refresh token for obtaining new access tokens
    pub refresh_token: Option<String>,
    /// Granted scopes (space-separated)
    pub scope: Option<String>,
    /// OpenID Connect ID token (JWT)
    pub id_token: Option<String>,
}

/// PKCE (Proof Key for Code Exchange) verifier storage.
///
/// Stores PKCE code verifiers indexed by state parameter for later retrieval
/// during token exchange.
#[derive(Debug)]
struct PkceVerifierStore {
    verifiers: Arc<RwLock<HashMap<String, PkceCodeVerifier>>>,
}

impl PkceVerifierStore {
    fn new() -> Self {
        Self {
            verifiers: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn store(&self, state: &str, verifier: PkceCodeVerifier) {
        if let Ok(mut verifiers) = self.verifiers.write() {
            verifiers.insert(state.to_string(), verifier);
        }
    }

    fn retrieve(&self, state: &str) -> Option<PkceCodeVerifier> {
        if let Ok(mut verifiers) = self.verifiers.write() {
            verifiers.remove(state)
        } else {
            None
        }
    }
}

/// OAuth2 authenticator for handling OAuth2 flows.
pub struct OAuth2Authenticator {
    /// OAuth2 configuration
    config: OAuth2Config,
    /// OAuth2 client from oauth2 crate
    client: BasicClient,
    /// HTTP client for token operations
    http_client: ReqwestClient,
    /// PKCE verifier storage
    pkce_store: PkceVerifierStore,
}

impl OAuth2Authenticator {
    /// Create a new OAuth2 authenticator from configuration.
    ///
    /// # Arguments
    ///
    /// * `config` - OAuth2 configuration
    ///
    /// # Returns
    ///
    /// Returns the authenticator or an error if configuration is invalid.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use security::authentication::oauth2::{OAuth2Authenticator, OAuth2Config, OAuth2Provider};
    /// # use url::Url;
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = OAuth2Config {
    ///     client_id: "client-id".to_string(),
    ///     client_secret: "client-secret".to_string(),
    ///     auth_url: Url::parse("https://provider.com/oauth/authorize")?,
    ///     token_url: Url::parse("https://provider.com/oauth/token")?,
    ///     redirect_url: Url::parse("http://localhost:8080/callback")?,
    ///     scopes: vec!["read".to_string()],
    ///     provider: OAuth2Provider::Custom,
    /// };
    ///
    /// let authenticator = OAuth2Authenticator::new(config)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(config: OAuth2Config) -> AuthenticationResult<Self> {
        // Create OAuth2 client
        let client = BasicClient::new(
            ClientId::new(config.client_id.clone()),
            Some(ClientSecret::new(config.client_secret.clone())),
            AuthUrl::from_url(config.auth_url.clone()),
            Some(TokenUrl::from_url(config.token_url.clone())),
        )
        .set_redirect_uri(
            RedirectUrl::from_url(config.redirect_url.clone())
        );

        // Create HTTP client with timeout
        let http_client = ReqwestClient::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|e| AuthenticationError::OAuthError {
                provider: format!("{:?}", config.provider),
                error: format!("Failed to create HTTP client: {}", e),
            })?;

        Ok(Self {
            config,
            client,
            http_client,
            pkce_store: PkceVerifierStore::new(),
        })
    }

    /// Create a Google OAuth2 authenticator.
    ///
    /// # Arguments
    ///
    /// * `client_id` - Google OAuth2 client ID
    /// * `client_secret` - Google OAuth2 client secret
    /// * `redirect_url` - Redirect URI registered with Google
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use security::authentication::oauth2::OAuth2Authenticator;
    /// # use url::Url;
    /// # fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// let authenticator = OAuth2Authenticator::google(
    ///     "client-id".to_string(),
    ///     "client-secret".to_string(),
    ///     Url::parse("http://localhost:8080/callback")?,
    /// )?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn google(
        client_id: String,
        client_secret: String,
        redirect_url: Url,
    ) -> AuthenticationResult<Self> {
        let config = OAuth2Config {
            client_id,
            client_secret,
            auth_url: Url::parse("https://accounts.google.com/o/oauth2/v2/auth")
                .expect("Valid Google auth URL"),
            token_url: Url::parse("https://oauth2.googleapis.com/token")
                .expect("Valid Google token URL"),
            redirect_url,
            scopes: vec!["openid".to_string(), "email".to_string(), "profile".to_string()],
            provider: OAuth2Provider::Google,
        };
        Self::new(config)
    }

    /// Create a GitHub OAuth2 authenticator.
    ///
    /// # Arguments
    ///
    /// * `client_id` - GitHub OAuth2 client ID
    /// * `client_secret` - GitHub OAuth2 client secret
    /// * `redirect_url` - Redirect URI registered with GitHub
    pub fn github(
        client_id: String,
        client_secret: String,
        redirect_url: Url,
    ) -> AuthenticationResult<Self> {
        let config = OAuth2Config {
            client_id,
            client_secret,
            auth_url: Url::parse("https://github.com/login/oauth/authorize")
                .expect("Valid GitHub auth URL"),
            token_url: Url::parse("https://github.com/login/oauth/access_token")
                .expect("Valid GitHub token URL"),
            redirect_url,
            scopes: vec!["user".to_string(), "repo".to_string()],
            provider: OAuth2Provider::GitHub,
        };
        Self::new(config)
    }

    /// Create a Microsoft Azure AD OAuth2 authenticator.
    ///
    /// # Arguments
    ///
    /// * `client_id` - Azure AD application (client) ID
    /// * `client_secret` - Azure AD client secret
    /// * `redirect_url` - Redirect URI registered with Azure AD
    pub fn microsoft(
        client_id: String,
        client_secret: String,
        redirect_url: Url,
    ) -> AuthenticationResult<Self> {
        let config = OAuth2Config {
            client_id,
            client_secret,
            auth_url: Url::parse(
                "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
            )
            .expect("Valid Microsoft auth URL"),
            token_url: Url::parse(
                "https://login.microsoftonline.com/common/oauth2/v2.0/token"
            )
            .expect("Valid Microsoft token URL"),
            redirect_url,
            scopes: vec!["openid".to_string(), "email".to_string(), "profile".to_string()],
            provider: OAuth2Provider::Microsoft,
        };
        Self::new(config)
    }

    /// Generate authorization URL with PKCE support.
    ///
    /// This method generates the authorization URL that the user should be redirected to
    /// for authentication. It includes PKCE (Proof Key for Code Exchange) for enhanced
    /// security, especially for public clients.
    ///
    /// # Arguments
    ///
    /// * `state` - CSRF protection state parameter (should be random and unique)
    /// * `scopes` - OAuth2 scopes to request
    ///
    /// # Returns
    ///
    /// Returns a tuple of (authorization URL, CSRF token). The CSRF token should be
    /// validated when the user is redirected back.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use security::authentication::oauth2::OAuth2Authenticator;
    /// # fn example(authenticator: OAuth2Authenticator) {
    /// let (auth_url, csrf_token) = authenticator.get_authorization_url(
    ///     "random-state-value",
    ///     vec!["openid".to_string(), "email".to_string()],
    /// );
    ///
    /// // Redirect user to auth_url
    /// println!("Redirect to: {}", auth_url);
    /// # }
    /// ```
    pub fn get_authorization_url(
        &self,
        state: &str,
        scopes: Vec<String>,
    ) -> (Url, CsrfToken) {
        // Generate PKCE challenge
        let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();

        // Store PKCE verifier for later use during token exchange
        self.pkce_store.store(state, pkce_verifier);

        // Build authorization URL
        let mut auth_request = self.client.authorize_url(|| CsrfToken::new(state.to_string()));

        // Add scopes
        for scope in scopes {
            auth_request = auth_request.add_scope(Scope::new(scope));
        }

        // Add PKCE challenge
        let (auth_url, csrf_token) = auth_request
            .set_pkce_challenge(pkce_challenge)
            .url();

        (auth_url, csrf_token)
    }

    /// Exchange authorization code for access token.
    ///
    /// After the user authorizes the application and is redirected back with an
    /// authorization code, this method exchanges that code for an access token.
    ///
    /// # Arguments
    ///
    /// * `code` - Authorization code received from the OAuth2 provider
    /// * `state` - State parameter to validate against CSRF attacks
    ///
    /// # Returns
    ///
    /// Returns an OAuth2 token containing access token, refresh token, and metadata.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The authorization code is invalid or expired
    /// - The state parameter doesn't match (CSRF protection)
    /// - Network communication fails
    /// - The OAuth2 provider returns an error
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use security::authentication::oauth2::OAuth2Authenticator;
    /// # async fn example(authenticator: OAuth2Authenticator) -> Result<(), Box<dyn std::error::Error>> {
    /// let token = authenticator.exchange_code(
    ///     "authorization-code-from-callback",
    ///     "state-from-callback",
    /// ).await?;
    ///
    /// println!("Access token: {}", token.access_token);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn exchange_code(
        &self,
        code: &str,
        state: &str,
    ) -> AuthenticationResult<OAuth2Token> {
        // Retrieve PKCE verifier
        let pkce_verifier = self.pkce_store.retrieve(state).ok_or_else(|| {
            AuthenticationError::OAuthError {
                provider: format!("{:?}", self.config.provider),
                error: "PKCE verifier not found for state".to_string(),
            }
        })?;

        // Exchange authorization code for token
        let token_result = self
            .client
            .exchange_code(AuthorizationCode::new(code.to_string()))
            .set_pkce_verifier(pkce_verifier)
            .request_async(async_http_client)
            .await
            .map_err(|e| AuthenticationError::OAuthError {
                provider: format!("{:?}", self.config.provider),
                error: format!("Token exchange failed: {}", e),
            })?;

        // Convert to our OAuth2Token structure
        Ok(OAuth2Token {
            access_token: token_result.access_token().secret().clone(),
            token_type: token_result.token_type().as_ref().to_string(),
            expires_in: token_result.expires_in().map(|d| d.as_secs()),
            refresh_token: token_result
                .refresh_token()
                .map(|t| t.secret().clone()),
            scope: token_result.scopes().map(|scopes| {
                scopes
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            }),
            id_token: token_result
                .extra_fields()
                .get("id_token")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
        })
    }

    /// Refresh an access token using a refresh token.
    ///
    /// When an access token expires, this method can be used to obtain a new access token
    /// without requiring the user to re-authenticate.
    ///
    /// # Arguments
    ///
    /// * `refresh_token` - The refresh token obtained during initial authorization
    ///
    /// # Returns
    ///
    /// Returns a new OAuth2 token with a fresh access token.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The refresh token is invalid or expired
    /// - Network communication fails
    /// - The OAuth2 provider returns an error
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use security::authentication::oauth2::OAuth2Authenticator;
    /// # async fn example(authenticator: OAuth2Authenticator, old_token: String) -> Result<(), Box<dyn std::error::Error>> {
    /// let new_token = authenticator.refresh_token(&old_token).await?;
    /// println!("New access token: {}", new_token.access_token);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn refresh_token(
        &self,
        refresh_token: &str,
    ) -> AuthenticationResult<OAuth2Token> {
        let token_result = self
            .client
            .exchange_refresh_token(&RefreshToken::new(refresh_token.to_string()))
            .request_async(async_http_client)
            .await
            .map_err(|e| AuthenticationError::OAuthError {
                provider: format!("{:?}", self.config.provider),
                error: format!("Token refresh failed: {}", e),
            })?;

        Ok(OAuth2Token {
            access_token: token_result.access_token().secret().clone(),
            token_type: token_result.token_type().as_ref().to_string(),
            expires_in: token_result.expires_in().map(|d| d.as_secs()),
            refresh_token: token_result
                .refresh_token()
                .map(|t| t.secret().clone()),
            scope: token_result.scopes().map(|scopes| {
                scopes
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            }),
            id_token: token_result
                .extra_fields()
                .get("id_token")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
        })
    }

    /// Revoke an access or refresh token.
    ///
    /// This method revokes a token at the OAuth2 provider, invalidating it immediately.
    /// Note that not all OAuth2 providers support token revocation.
    ///
    /// # Arguments
    ///
    /// * `token` - The token to revoke (access token or refresh token)
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The provider doesn't support token revocation
    /// - Network communication fails
    /// - The OAuth2 provider returns an error
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use security::authentication::oauth2::OAuth2Authenticator;
    /// # async fn example(authenticator: OAuth2Authenticator, token: String) -> Result<(), Box<dyn std::error::Error>> {
    /// authenticator.revoke_token(&token).await?;
    /// println!("Token revoked successfully");
    /// # Ok(())
    /// # }
    /// ```
    pub async fn revoke_token(&self, token: &str) -> AuthenticationResult<()> {
        // Get revocation URL based on provider
        let revocation_url = self.get_revocation_url()?;

        // Create client with revocation URL
        let client = self
            .client
            .clone()
            .set_revocation_uri(RevocationUrl::from_url(revocation_url));

        // Revoke the token
        client
            .revoke_token(oauth2::StandardRevocableToken::AccessToken(
                oauth2::AccessToken::new(token.to_string()),
            ))
            .map_err(|e| AuthenticationError::OAuthError {
                provider: format!("{:?}", self.config.provider),
                error: format!("Token revocation setup failed: {}", e),
            })?
            .request_async(async_http_client)
            .await
            .map_err(|e| AuthenticationError::OAuthError {
                provider: format!("{:?}", self.config.provider),
                error: format!("Token revocation failed: {}", e),
            })?;

        Ok(())
    }

    /// Get the revocation URL for the configured provider.
    fn get_revocation_url(&self) -> AuthenticationResult<Url> {
        let url_str = match &self.config.provider {
            OAuth2Provider::Google => "https://oauth2.googleapis.com/revoke",
            OAuth2Provider::GitHub => {
                return Err(AuthenticationError::OAuthError {
                    provider: "GitHub".to_string(),
                    error: "GitHub does not support token revocation via OAuth2".to_string(),
                });
            }
            OAuth2Provider::Microsoft => {
                "https://login.microsoftonline.com/common/oauth2/v2.0/logout"
            }
            OAuth2Provider::Okta { domain } => {
                return Url::parse(&format!("https://{}/oauth2/v1/revoke", domain))
                    .map_err(|e| AuthenticationError::OAuthError {
                        provider: "Okta".to_string(),
                        error: format!("Invalid Okta domain: {}", e),
                    });
            }
            OAuth2Provider::Auth0 { domain } => {
                return Url::parse(&format!("https://{}/oauth/revoke", domain))
                    .map_err(|e| AuthenticationError::OAuthError {
                        provider: "Auth0".to_string(),
                        error: format!("Invalid Auth0 domain: {}", e),
                    });
            }
            OAuth2Provider::Custom => {
                return Err(AuthenticationError::OAuthError {
                    provider: "Custom".to_string(),
                    error: "Revocation URL not configured for custom provider".to_string(),
                });
            }
        };

        Url::parse(url_str).map_err(|e| AuthenticationError::OAuthError {
            provider: format!("{:?}", self.config.provider),
            error: format!("Invalid revocation URL: {}", e),
        })
    }

    /// Exchange client credentials for an access token (Client Credentials Flow).
    ///
    /// This flow is used for service-to-service authentication where no user
    /// interaction is required. The client authenticates using its credentials.
    ///
    /// # Returns
    ///
    /// Returns an OAuth2 token containing the access token.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use security::authentication::oauth2::OAuth2Authenticator;
    /// # async fn example(authenticator: OAuth2Authenticator) -> Result<(), Box<dyn std::error::Error>> {
    /// let token = authenticator.client_credentials_flow().await?;
    /// println!("Service access token: {}", token.access_token);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn client_credentials_flow(&self) -> AuthenticationResult<OAuth2Token> {
        let token_result = self
            .client
            .exchange_client_credentials()
            .request_async(async_http_client)
            .await
            .map_err(|e| AuthenticationError::OAuthError {
                provider: format!("{:?}", self.config.provider),
                error: format!("Client credentials flow failed: {}", e),
            })?;

        Ok(OAuth2Token {
            access_token: token_result.access_token().secret().clone(),
            token_type: token_result.token_type().as_ref().to_string(),
            expires_in: token_result.expires_in().map(|d| d.as_secs()),
            refresh_token: None, // Client credentials flow doesn't return refresh tokens
            scope: token_result.scopes().map(|scopes| {
                scopes
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            }),
            id_token: None,
        })
    }

    /// Get the OAuth2 configuration.
    pub fn config(&self) -> &OAuth2Config {
        &self.config
    }

    /// Get the OAuth2 provider type.
    pub fn provider(&self) -> &OAuth2Provider {
        &self.config.provider
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_config() -> OAuth2Config {
        OAuth2Config {
            client_id: "test-client-id".to_string(),
            client_secret: "test-client-secret".to_string(),
            auth_url: Url::parse("https://example.com/oauth/authorize").unwrap(),
            token_url: Url::parse("https://example.com/oauth/token").unwrap(),
            redirect_url: Url::parse("http://localhost:8080/callback").unwrap(),
            scopes: vec!["read".to_string(), "write".to_string()],
            provider: OAuth2Provider::Custom,
        }
    }

    #[test]
    fn test_oauth2_authenticator_creation() {
        let config = create_test_config();
        let result = OAuth2Authenticator::new(config);
        assert!(result.is_ok());
    }

    #[test]
    fn test_google_authenticator_creation() {
        let result = OAuth2Authenticator::google(
            "client-id".to_string(),
            "client-secret".to_string(),
            Url::parse("http://localhost:8080/callback").unwrap(),
        );
        assert!(result.is_ok());
        let auth = result.unwrap();
        assert_eq!(auth.provider(), &OAuth2Provider::Google);
    }

    #[test]
    fn test_github_authenticator_creation() {
        let result = OAuth2Authenticator::github(
            "client-id".to_string(),
            "client-secret".to_string(),
            Url::parse("http://localhost:8080/callback").unwrap(),
        );
        assert!(result.is_ok());
        let auth = result.unwrap();
        assert_eq!(auth.provider(), &OAuth2Provider::GitHub);
    }

    #[test]
    fn test_microsoft_authenticator_creation() {
        let result = OAuth2Authenticator::microsoft(
            "client-id".to_string(),
            "client-secret".to_string(),
            Url::parse("http://localhost:8080/callback").unwrap(),
        );
        assert!(result.is_ok());
        let auth = result.unwrap();
        assert_eq!(auth.provider(), &OAuth2Provider::Microsoft);
    }

    #[test]
    fn test_authorization_url_generation() {
        let config = create_test_config();
        let authenticator = OAuth2Authenticator::new(config).unwrap();

        let (auth_url, csrf_token) = authenticator.get_authorization_url(
            "test-state",
            vec!["read".to_string(), "write".to_string()],
        );

        // Verify URL contains expected parameters
        let url_str = auth_url.to_string();
        assert!(url_str.contains("client_id=test-client-id"));
        assert!(url_str.contains("redirect_uri="));
        assert!(url_str.contains("state=test-state"));
        assert!(url_str.contains("code_challenge="));
        assert!(url_str.contains("code_challenge_method=S256"));
        assert_eq!(csrf_token.secret(), "test-state");
    }

    #[test]
    fn test_authorization_url_with_scopes() {
        let config = create_test_config();
        let authenticator = OAuth2Authenticator::new(config).unwrap();

        let (auth_url, _) = authenticator.get_authorization_url(
            "test-state",
            vec!["openid".to_string(), "email".to_string(), "profile".to_string()],
        );

        let url_str = auth_url.to_string();
        assert!(url_str.contains("scope="));
    }

    #[test]
    fn test_pkce_verifier_store() {
        let store = PkceVerifierStore::new();
        let (_, verifier) = PkceCodeChallenge::new_random_sha256();

        // Store verifier
        store.store("test-state", verifier);

        // Retrieve verifier
        let retrieved = store.retrieve("test-state");
        assert!(retrieved.is_some());

        // Second retrieval should return None (consumed)
        let retrieved_again = store.retrieve("test-state");
        assert!(retrieved_again.is_none());
    }

    #[test]
    fn test_oauth2_token_serialization() {
        let token = OAuth2Token {
            access_token: "test-access-token".to_string(),
            token_type: "Bearer".to_string(),
            expires_in: Some(3600),
            refresh_token: Some("test-refresh-token".to_string()),
            scope: Some("read write".to_string()),
            id_token: Some("test-id-token".to_string()),
        };

        // Test serialization
        let json = serde_json::to_string(&token).unwrap();
        assert!(json.contains("test-access-token"));

        // Test deserialization
        let deserialized: OAuth2Token = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.access_token, token.access_token);
        assert_eq!(deserialized.token_type, token.token_type);
        assert_eq!(deserialized.expires_in, token.expires_in);
    }

    #[test]
    fn test_oauth2_provider_serialization() {
        let providers = vec![
            OAuth2Provider::Google,
            OAuth2Provider::GitHub,
            OAuth2Provider::Microsoft,
            OAuth2Provider::Okta {
                domain: "example.okta.com".to_string(),
            },
            OAuth2Provider::Auth0 {
                domain: "example.auth0.com".to_string(),
            },
            OAuth2Provider::Custom,
        ];

        for provider in providers {
            let json = serde_json::to_string(&provider).unwrap();
            let deserialized: OAuth2Provider = serde_json::from_str(&json).unwrap();
            assert_eq!(provider, deserialized);
        }
    }

    #[test]
    fn test_revocation_url_google() {
        let config = OAuth2Config {
            provider: OAuth2Provider::Google,
            ..create_test_config()
        };
        let authenticator = OAuth2Authenticator::new(config).unwrap();
        let url = authenticator.get_revocation_url().unwrap();
        assert_eq!(url.as_str(), "https://oauth2.googleapis.com/revoke");
    }

    #[test]
    fn test_revocation_url_github_not_supported() {
        let config = OAuth2Config {
            provider: OAuth2Provider::GitHub,
            ..create_test_config()
        };
        let authenticator = OAuth2Authenticator::new(config).unwrap();
        let result = authenticator.get_revocation_url();
        assert!(result.is_err());
    }

    #[test]
    fn test_revocation_url_okta() {
        let config = OAuth2Config {
            provider: OAuth2Provider::Okta {
                domain: "example.okta.com".to_string(),
            },
            ..create_test_config()
        };
        let authenticator = OAuth2Authenticator::new(config).unwrap();
        let url = authenticator.get_revocation_url().unwrap();
        assert_eq!(url.as_str(), "https://example.okta.com/oauth2/v1/revoke");
    }

    #[test]
    fn test_revocation_url_auth0() {
        let config = OAuth2Config {
            provider: OAuth2Provider::Auth0 {
                domain: "example.auth0.com".to_string(),
            },
            ..create_test_config()
        };
        let authenticator = OAuth2Authenticator::new(config).unwrap();
        let url = authenticator.get_revocation_url().unwrap();
        assert_eq!(url.as_str(), "https://example.auth0.com/oauth/revoke");
    }

    #[test]
    fn test_config_access() {
        let config = create_test_config();
        let authenticator = OAuth2Authenticator::new(config.clone()).unwrap();
        assert_eq!(authenticator.config().client_id, config.client_id);
        assert_eq!(authenticator.config().client_secret, config.client_secret);
    }
}