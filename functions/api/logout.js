export async function onRequestGet(context) {
  const url = new URL(context.request.url);
  const headers = new Headers();
  headers.set("Location", `${url.origin}/`);
  headers.append(
    "Set-Cookie",
    "cf_lab_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
  );
  return new Response(null, { status: 302, headers });
}
