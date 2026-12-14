// Login checks must not share a user's session or follow credentials to another origin.
export function validateLocalOrigin(value) {
  const url = new URL(value);
  if (
    value !== url.origin ||
    !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) ||
    !["http:", "https:"].includes(url.protocol)
  ) {
    throw new Error("Use an explicit local HTTP(S) origin for the test server.");
  }
}

export async function withTestLogin({ origin, username, password }, check, request = fetch) {
  validateLocalOrigin(origin);
  if (!username?.trim() || !password) throw new Error("Dedicated local test credentials are required.");
  const post = (endpoint, options) =>
    request(origin + endpoint, {
      method: "POST",
      redirect: "error",
      cache: "no-store",
      signal: AbortSignal.timeout(15000),
      ...options,
    });
  const login = await post("/api/auth/login", {
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  if (login.status !== 200) throw new Error("Local test login failed: HTTP " + login.status);
  const { token } = await login.json();
  if (typeof token !== "string" || !token.trim()) throw new Error("Invalid local login response.");
  let outcome;
  let failure;
  try {
    outcome = await check(token);
  } catch (error) {
    failure = error;
  }
  let logoutFailure;
  try {
    const result = await post("/api/auth/logout", { headers: { Authorization: "Bearer " + token } });
    if (!result.ok) logoutFailure = new Error("Could not confirm test logout: HTTP " + result.status);
  } catch (error) {
    logoutFailure = error;
  }
  if (failure && logoutFailure) throw new AggregateError([failure, logoutFailure], "Test and logout failed");
  if (failure) throw failure;
  if (logoutFailure) throw logoutFailure;
  return outcome;
}
