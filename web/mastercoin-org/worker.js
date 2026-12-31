export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    if (path === "/download.html" || path === "/download") {
      return Response.redirect("https://github.com/mastercoin-MSC/mastercoin-core/releases", 302);
    }
    if (path === "/omnicore") {
      return Response.redirect("https://github.com/mastercoin-MSC/mastercoin-core", 302);
    }
    if (path === "/robots.txt") {
      const prod = url.hostname === "mastercoin.org" || url.hostname === "www.mastercoin.org";
      const body = prod ? "User-agent: *\nAllow: /\n" : "User-agent: *\nDisallow: /\n";
      return new Response(body, {
        status: 200,
        headers: {
          "content-type": "text/plain; charset=utf-8",
          "cache-control": "public, max-age=300",
          "x-content-type-options": "nosniff"
        }
      });
    }
    return env.ASSETS.fetch(request);
  }
};
