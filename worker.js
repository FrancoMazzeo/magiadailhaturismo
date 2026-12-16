const LOGIN_URL =
  "https://sdojltyaccolilpmwktc.supabase.co/functions/v1/leme-login";

function resposta(status, mensagem) {
  return new Response(
    JSON.stringify({
      sucesso: false,
      mensagem
    }),
    {
      status,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store"
      }
    }
  );
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname !== "/api/login") {
      return env.ASSETS.fetch(request);
    }

    if (url.hostname !== "useleme.app.br") {
      return resposta(403, "Origem não autorizada.");
    }

    if (request.method !== "POST") {
      return resposta(405, "Método não permitido.");
    }

    const origin = request.headers.get("Origin");

    if (origin && origin !== "https://useleme.app.br") {
      return resposta(403, "Origem não autorizada.");
    }

    const ip = request.headers.get("CF-Connecting-IP");
    const secret = env.LEME_INTERNAL_SECRET;

    console.log("LEME_DIAGNOSTICO", {
      ip_presente: Boolean(ip),
      secret_presente: Boolean(secret),
      secret_longitud: typeof secret === "string"
        ? secret.trim().length
        : 0
    });

    if (!ip || !secret) {
      return resposta(
        503,
        "Serviço temporariamente indisponível."
      );
    }

    try {
      const encoder = new TextEncoder();

      const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(secret.trim()),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
      );

      const signature = await crypto.subtle.sign(
        "HMAC",
        key,
        encoder.encode(ip)
      );

      const ipHash = Array.from(
        new Uint8Array(signature),
        b => b.toString(16).padStart(2, "0")
      ).join("");

      const upstream = await fetch(LOGIN_URL, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-LEME-Internal": secret.trim(),
          "X-LEME-IP": ipHash
        },
        body: request.body,
        redirect: "error"
      });

      return new Response(upstream.body, {
        status: upstream.status,
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": "no-store"
        }
      });

    } catch {
      return resposta(
        503,
        "Serviço temporariamente indisponível."
      );
    }
  }
};
