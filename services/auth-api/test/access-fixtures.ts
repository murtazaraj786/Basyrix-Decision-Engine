/** Fixed test-only RSA keypair + a JWT signed with it, used to exercise Cloudflare Access
 * verification without a live Access application. Never used outside tests. */
export const TEST_TEAM_DOMAIN = "test-team.cloudflareaccess.com";
export const TEST_AUD = "test-aud";
export const TEST_KID = "test-kid";

export const TEST_JWKS = {
  keys: [
    {
      kid: TEST_KID,
      kty: "RSA",
      n: "r-I2uhm_9Rvk_O5Mu9tZSH7WQCyFlRtNrWm_54Jy-oljFVvPJQ1WlX9cOHEv9CFK3FYR9UgdJwfV_xysxFbU4hKTf-RX3rbFtXJHjM-W4DNkRzZMuFPXC4zuVMLIooTdorEjlrDbaHKyf8PI-tK8q-m8p1rHv0Fo6eACF6J_YvB1r6YRCoKO8mZ6uchR0lYAt9IUKm4gZqhcmTGqHsKC16uO34hApS6LktdDQhCA_gv2-a4bf1MJuTEL9zpOu5MjLACG9yxJL8UHREooMm3IlJVWXdIc6DQ2NYqQyEHNXqcO00h6kjPvqdRelXdtHdk2nG_lnl0jcwtxQJ-H0BAhVQ",
      e: "AQAB",
    },
  ],
};

/** Signed with the matching private key: header {alg:RS256,kid:test-kid}, payload
 * {email:admin@example.com, aud:test-aud, iss:https://test-team.cloudflareaccess.com, exp:4102444800
 * (year 2100 -- fixed far-future so this fixture never expires)}. */
export const VALID_ACCESS_JWT =
  "eyJhbGciOiJSUzI1NiIsImtpZCI6InRlc3Qta2lkIiwidHlwIjoiSldUIn0.eyJlbWFpbCI6ImFkbWluQGV4YW1wbGUuY29tIiwiYXVkIjoidGVzdC1hdWQiLCJpc3MiOiJodHRwczovL3Rlc3QtdGVhbS5jbG91ZGZsYXJlYWNjZXNzLmNvbSIsImV4cCI6NDEwMjQ0NDgwMH0.AJ7idTtbH1lRNBV1-m00jqhEU97RSjx919tPTNy8HwSn70mDtZ0KxNI-B1T4--mSz7hfnzs-1LxFSfqZx0BXk6mHZPOsY2dc_oSGw0nNqTcVVdYgmx9bDpDa8yVmckXBicg2aKASAME4lEqvtfWowiDVWLgqzayZg8vKBtaUdyM2iibzmKl76U6XxXInvFy_vUmF3JCCCPlsfOAuv5JwJ1DhvB074wBpVhLyVvEo5x3S8szXZB_e4HqjZj0ajsg_cf8qlyt2Thh-CROGo7VM0ReuEgSGvRvnwI3o6xSUA1XqEq2lijAIuXPOUECdNvM0pdsna4J4vTnvbTEMIjMcGQ";
