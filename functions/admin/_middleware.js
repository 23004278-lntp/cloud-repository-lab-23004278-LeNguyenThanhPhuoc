const SECURITY_HEADERS = {
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
  "Content-Security-Policy": "default-src 'self'; style-src 'self' https://fonts.googleapis.com https://cdnjs.cloudflare.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' https://upload.wikimedia.org data:; connect-src 'self' https://cdnjs.cloudflare.com; script-src 'self'; frame-ancestors 'none';",
  "Cache-Control": "no-store, no-cache, must-revalidate",
};

function withSecurityHeaders(response) {
  const newHeaders = new Headers(response.headers);
  for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
    newHeaders.set(key, value);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: newHeaders,
  });
}

function redirectWithSecurity(location) {
  return new Response(null, {
    status: 302,
    headers: {
      Location: location,
      ...SECURITY_HEADERS,
    },
  });
}

function getCookie(cookieHeader, name) {
  if (!cookieHeader) return null;
  const parts = cookieHeader.split(";");
  for (const part of parts) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
}

function base64UrlDecode(str) {
  const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
  const base64 = str.replace(/-/g, "+").replace(/_/g, "/") + pad;
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function verifyJwtHS256(token, secret) {
  if (!secret || !token) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;

  const [encodedHeader, encodedPayload, encodedSig] = parts;
  const data = `${encodedHeader}.${encodedPayload}`;

  try {
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const sigBytes = base64UrlDecode(encodedSig);
    const isValid = await crypto.subtle.verify(
      "HMAC",
      key,
      sigBytes,
      new TextEncoder().encode(data)
    );
    if (!isValid) return null;

    const payloadJson = new TextDecoder().decode(base64UrlDecode(encodedPayload));
    const payload = JSON.parse(payloadJson);

    const now = Math.floor(Date.now() / 1000);
    if (!payload.exp || payload.exp < now) return null;

    return payload;
  } catch {
    return null;
  }
}

export async function onRequest(context) {
  const { request, env, next } = context;
  const url = new URL(request.url);

  const token = getCookie(request.headers.get("Cookie"), "cf_lab_session");
  if (!token) {
    return redirectWithSecurity(`${url.origin}/login.html?reason=unauthenticated`);
  }

  const payload = await verifyJwtHS256(token, env.SESSION_SECRET);
  if (!payload || !payload.username) {
    return redirectWithSecurity(`${url.origin}/login.html?reason=invalid_token`);
  }

  const allowedList = (env.ALLOWED_USERS || "")
    .split(",")
    .map((u) => u.trim().toLowerCase())
    .filter(Boolean);

  if (!allowedList.includes(String(payload.username).toLowerCase())) {
    const html = `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8">
  <title>403 Forbidden – Không có quyền truy cập</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <main class="container page-offset">
    <section class="card">
      <h1>403 – Truy cập bị từ chối (Forbidden)</h1>
      <p>Tài khoản GitHub <strong>${payload.username}</strong> đã xác thực thành công nhưng không nằm trong danh sách <code>ALLOWED_USERS</code>.</p>
      <div class="btn-group mt-16">
        <a href="/api/logout" class="btn btn-danger">Đăng xuất</a>
        <a href="/" class="btn btn-secondary">Quay lại trang chủ</a>
      </div>
    </section>
  </main>
  <footer class="footer">
    <p>&copy; 2026 Lê Nguyễn Thanh Phước – MSSV: 23004278</p>
  </footer>
</body>
</html>`;
    return new Response(html, {
      status: 403,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        ...SECURITY_HEADERS,
      },
    });
  }

  const response = await next();
  return withSecurityHeaders(response);
}
