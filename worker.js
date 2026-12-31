import { Buffer } from "node:buffer";

export default {
  async fetch(request, env) {
    if (request.method !== "POST") {
      return new Response(
        JSON.stringify({ ok: false, error: "Send POST with pssh and licenseUrl" }),
        { status: 405, headers: { "Content-Type": "application/json" } }
      );
    }

    try {
      const body = await request.json();
      const pssh = body?.pssh;
      const licenseUrl = body?.licenseUrl;
      const wvdBase64 = env.WVD_BASE64;

      if (!pssh || !licenseUrl) {
        return new Response(
          JSON.stringify({ ok: false, error: "pssh and licenseUrl required" }),
          { status: 400, headers: { "Content-Type": "application/json" } }
        );
      }

      if (!wvdBase64) {
        return new Response(
          JSON.stringify({ ok: false, error: "Missing WVD_BASE64 secret" }),
          { status: 500, headers: { "Content-Type": "application/json" } }
        );
      }

      // widevine package runtime support check
      const widevineMod = await import("widevine");
      const wvdBytes = Buffer.from(wvdBase64, "base64");

      return new Response(
        JSON.stringify({
          ok: true,
          loadedModule: Object.keys(widevineMod),
          wvdBytesLength: wvdBytes.length,
          psshReceived: pssh.slice(0, 24) + "...",
          licenseHost: new URL(licenseUrl).host
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    } catch (err) {
      return new Response(
        JSON.stringify({ ok: false, error: String(err?.message || err) }),
        { status: 500, headers: { "Content-Type": "application/json" } }
      );
    }
  }
};
