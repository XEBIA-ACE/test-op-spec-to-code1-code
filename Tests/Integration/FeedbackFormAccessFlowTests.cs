using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Xunit;

namespace ApiGateway.Tests.Integration
{
    /// <summary>
    /// Integration tests that simulate the user's access flow from HRMS to the feedback form,
    /// verifying that authentication mechanisms and form accessibility work seamlessly.
    /// Acceptance Criteria:
    ///   - Integration tests simulate user access via HRMS
    ///   - All authentication mechanisms are verified
    ///   - Feedback form is accessible without issues
    /// </summary>
    public class FeedbackFormAccessFlowTests : IClassFixture<WebApplicationFactory<Program>>
    {
        private readonly WebApplicationFactory<Program> _factory;
        private readonly HttpClient _client;

        // JWT settings that mirror appsettings.Development.json
        private const string JwtKey = "development-secret-key-for-testing-only-256-bits";
        private const string JwtIssuer = "ApiGateway";
        private const string JwtAudience = "ApiGatewayUsers";

        public FeedbackFormAccessFlowTests(WebApplicationFactory<Program> factory)
        {
            _factory = factory.WithWebHostBuilder(builder =>
            {
                builder.ConfigureAppConfiguration((_, config) =>
                {
                    // Override configuration to use known test values
                    config.AddInMemoryCollection(new Dictionary<string, string?>
                    {
                        ["Jwt:Key"] = JwtKey,
                        ["Jwt:Issuer"] = JwtIssuer,
                        ["Jwt:Audience"] = JwtAudience
                    });
                });
            });

            _client = _factory.CreateClient(new WebApplicationFactoryClientOptions
            {
                // Allow redirects so the full HRMS → feedback form navigation is followed
                AllowAutoRedirect = true
            });
        }

        // -----------------------------------------------------------------------
        // Helper: generate a valid JWT token the same way AuthController does
        // -----------------------------------------------------------------------
        private static string GenerateJwtToken(string username, DateTime? expires = null)
        {
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(JwtKey));
            var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            var claims = new[]
            {
                new Claim(ClaimTypes.Name, username),
                new Claim(ClaimTypes.NameIdentifier, Guid.NewGuid().ToString()),
                new Claim("username", username),
                // Simulate HRMS origin claim so downstream services can verify the source
                new Claim("source_system", "HRMS")
            };

            var token = new JwtSecurityToken(
                issuer: JwtIssuer,
                audience: JwtAudience,
                claims: claims,
                expires: expires ?? DateTime.UtcNow.AddHours(1),
                signingCredentials: credentials);

            return new JwtSecurityTokenHandler().WriteToken(token);
        }

        // -----------------------------------------------------------------------
        // Helper: attach a Bearer token to the shared client
        // -----------------------------------------------------------------------
        private void AuthorizeClient(string token)
        {
            _client.DefaultRequestHeaders.Authorization =
                new AuthenticationHeaderValue("Bearer", token);
        }

        private void ClearAuthorization()
        {
            _client.DefaultRequestHeaders.Authorization = null;
        }

        // -----------------------------------------------------------------------
        // 1. Simulate HRMS user obtaining a token via the auth endpoint
        // -----------------------------------------------------------------------
        [Fact]
        public async Task HrmsUser_CanObtainJwtToken_ViaAuthEndpoint()
        {
            // Arrange – credentials that represent an HRMS-originated login
            var loginPayload = new { Username = "hrms_user_01", Password = "HrmsP@ssw0rd" };

            // Act
            var response = await _client.PostAsJsonAsync("/api/auth/token", loginPayload);

            // Assert
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);

            var body = await response.Content.ReadAsStringAsync();
            using var doc = JsonDocument.Parse(body);

            // The response must contain a non-empty token field
            Assert.True(doc.RootElement.TryGetProperty("token", out var tokenElement),
                "Response should contain a 'token' property.");
            Assert.False(string.IsNullOrWhiteSpace(tokenElement.GetString()),
                "Token value must not be empty.");
        }

        // -----------------------------------------------------------------------
        // 2. Unauthenticated access to the feedback form (protected endpoint) is denied
        // -----------------------------------------------------------------------
        [Fact]
        public async Task FeedbackForm_IsNotAccessible_WithoutAuthentication()
        {
            // Arrange – no Authorization header
            ClearAuthorization();

            // Act – attempt to reach the protected test/feedback endpoint
            var response = await _client.PostAsJsonAsync("/api/test",
                new { Message = "feedback attempt without auth" });

            // Assert – must be rejected with 401
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }

        // -----------------------------------------------------------------------
        // 3. Full HRMS → feedback form access flow (happy path)
        //    Step 1: obtain token  →  Step 2: access feedback form
        // -----------------------------------------------------------------------
        [Fact]
        public async Task HrmsUser_CanAccessFeedbackForm_AfterAuthentication()
        {
            // --- Step 1: Simulate HRMS login to obtain JWT ---
            var loginPayload = new { Username = "hrms_employee", Password = "ValidPass123" };
            var tokenResponse = await _client.PostAsJsonAsync("/api/auth/token", loginPayload);
            Assert.Equal(HttpStatusCode.OK, tokenResponse.StatusCode);

            var tokenBody = await tokenResponse.Content.ReadAsStringAsync();
            using var tokenDoc = JsonDocument.Parse(tokenBody);
            var jwtToken = tokenDoc.RootElement.GetProperty("token").GetString();
            Assert.False(string.IsNullOrWhiteSpace(jwtToken), "JWT token must be present.");

            // --- Step 2: Use the token to access the feedback form endpoint ---
            AuthorizeClient(jwtToken!);

            var feedbackPayload = new
            {
                Message = "Feedback submitted via HRMS transition",
                AdditionalData = new Dictionary<string, object>
                {
                    ["source"] = "HRMS",
                    ["category"] = "RetryEvent"
                }
            };

            var feedbackResponse = await _client.PostAsJsonAsync("/api/test", feedbackPayload);

            // Assert – form is accessible and returns success
            Assert.Equal(HttpStatusCode.OK, feedbackResponse.StatusCode);

            var feedbackBody = await feedbackResponse.Content.ReadAsStringAsync();
            using var feedbackDoc = JsonDocument.Parse(feedbackBody);

            Assert.True(feedbackDoc.RootElement.TryGetProperty("status", out var statusEl),
                "Response should contain a 'status' field.");
            Assert.Equal("Success", statusEl.GetString());
        }

        // -----------------------------------------------------------------------
        // 4. Expired HRMS token is rejected (authentication mechanism verification)
        // -----------------------------------------------------------------------
        [Fact]
        public async Task FeedbackForm_IsNotAccessible_WithExpiredHrmsToken()
        {
            // Arrange – generate a token that expired 1 hour ago
            var expiredToken = GenerateJwtToken("hrms_expired_user",
                expires: DateTime.UtcNow.AddHours(-1));

            AuthorizeClient(expiredToken);

            // Act
            var response = await _client.PostAsJsonAsync("/api/test",
                new { Message = "attempt with expired token" });

            // Assert
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }

        // -----------------------------------------------------------------------
        // 5. Token with wrong signing key is rejected (authentication mechanism verification)
        // -----------------------------------------------------------------------
        [Fact]
        public async Task FeedbackForm_IsNotAccessible_WithTamperedToken()
        {
            // Arrange – sign with a different key to simulate a tampered/forged HRMS token
            var wrongKey = new SymmetricSecurityKey(
                Encoding.UTF8.GetBytes("completely-wrong-key-that-does-not-match-256bits!!"));
            var credentials = new SigningCredentials(wrongKey, SecurityAlgorithms.HmacSha256);

            var tamperedToken = new JwtSecurityTokenHandler().WriteToken(
                new JwtSecurityToken(
                    issuer: JwtIssuer,
                    audience: JwtAudience,
                    claims: new[] { new Claim(ClaimTypes.Name, "attacker") },
                    expires: DateTime.UtcNow.AddHours(1),
                    signingCredentials: credentials));

            AuthorizeClient(tamperedToken);

            // Act
            var response = await _client.PostAsJsonAsync("/api/test",
                new { Message = "tampered token attempt" });

            // Assert
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }

        // -----------------------------------------------------------------------
        // 6. Health check is reachable without authentication (gateway liveness)
        // -----------------------------------------------------------------------
        [Fact]
        public async Task HealthEndpoint_IsAccessible_WithoutAuthentication()
        {
            // Arrange
            ClearAuthorization();

            // Act
            var response = await _client.GetAsync("/api/health");

            // Assert – health endpoint must be publicly reachable
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        // -----------------------------------------------------------------------
        // 7. HRMS user with valid token can submit feedback with contact info and category
        //    (verifies all form fields are accepted)
        // -----------------------------------------------------------------------
        [Fact]
        public async Task FeedbackForm_AcceptsAllFields_ForAuthenticatedHrmsUser()
        {
            // Arrange – pre-built token simulating HRMS SSO hand-off
            var token = GenerateJwtToken("hrms_sso_user");
            AuthorizeClient(token);

            var feedbackPayload = new
            {
                Message = "Issue encountered during retry event – please review.",
                AdditionalData = new Dictionary<string, object>
                {
                    ["contactEmail"] = "employee@company.com",
                    ["contactPhone"] = "+1-555-0100",
                    ["issueCategory"] = "RetryEvent",
                    ["comments"] = "The retry failed three times before succeeding.",
                    ["source"] = "HRMS"
                }
            };

            // Act
            var response = await _client.PostAsJsonAsync("/api/test", feedbackPayload);

            // Assert
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);

            var body = await response.Content.ReadAsStringAsync();
            using var doc = JsonDocument.Parse(body);

            // Verify the response acknowledges the submission
            Assert.True(doc.RootElement.TryGetProperty("requestId", out _),
                "Response should echo back a requestId for traceability.");
            Assert.True(doc.RootElement.TryGetProperty("processedAt", out _),
                "Response should include a processedAt timestamp.");
        }

        // -----------------------------------------------------------------------
        // 8. Malformed / missing message body returns 400, not 500
        //    (form validation is working)
        // -----------------------------------------------------------------------
        [Fact]
        public async Task FeedbackForm_Returns400_WhenMessageIsEmpty()
        {
            // Arrange
            var token = GenerateJwtToken("hrms_validation_user");
            AuthorizeClient(token);

            var invalidPayload = new { Message = "" }; // empty message violates validation

            // Act
            var response = await _client.PostAsJsonAsync("/api/test", invalidPayload);

            // Assert
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        }
    }
}
