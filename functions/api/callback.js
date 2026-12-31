function base64UrlEncode(input) {
  const bytes = input instanceof Uint8Array ? input : new TextEncoder().encode(input);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function signJwtHS256(payload, secret) {
  const header = { alg: "HS256", typ: "JWT" };
  const encodedHeader = base64UrlEncode(JSON.stringify(header));
  const encodedPayload = base64UrlEncode(JSON.stringify(payload));
  const data = `${encodedHeader}.${encodedPayload}`;

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data));
  const encodedSig = base64UrlEncode(new Uint8Array(signature));
  return `${data}.${encodedSig}`;
}

export async function onRequestGet(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const code = url.searchParams.get("code");

  if (!code) {
    return Response.redirect(`${url.origin}/login.html?reason=oauth_cancelled`, 302);
  }

  const tokenResp = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify({
      client_id: env.GITHUB_CLIENT_ID,
      client_secret: env.GITHUB_CLIENT_SECRET,
      code,
      redirect_uri: `${url.origin}/api/callback`,
    }),
  });

  if (!tokenResp.ok) {
    return Response.redirect(`${url.origin}/login.html?reason=token_failed`, 302);
  }

  const tokenData = await tokenResp.json();
  const accessToken = tokenData.access_token;
  if (!accessToken) {
    return Response.redirect(`${url.origin}/login.html?reason=token_failed`, 302);
  }

  const userResp = await fetch("https://api.github.com/user", {
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "User-Agent": "Cloudflare-Pages-Lab-02",
      Accept: "application/vnd.github+json",
    },
  });

  if (!userResp.ok) {
    return Response.redirect(`${url.origin}/login.html?reason=token_failed`, 302);
  }

  const userData = await userResp.json();
  const username = userData.login;
  if (!username) {
    return Response.redirect(`${url.origin}/login.html?reason=token_failed`, 302);
  }

  const now = Math.floor(Date.now() / 1000);
  const payload = {
    username,
    provider: "github",
    iat: now,
    exp: now + 3600,
  };

  const jwt = await signJwtHS256(payload, env.SESSION_SECRET);

  const headers = new Headers();
  headers.set("Location", `${url.origin}/admin/`);
  headers.append(
    "Set-Cookie",
    `cf_lab_session=${jwt}; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Lax`
  );

  return new Response(null, { status: 302, headers });
}
