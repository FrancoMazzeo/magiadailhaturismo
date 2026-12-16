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

    if (
      typeof secret !== "string" ||
      !/^[a-f0-9]{64}$/.test(secret.trim())
    ) {
      console.error("LEME_SECRET_FORMATO_INVALIDO");

      return resposta(
        503,
        "Serviço temporariamente indisponível."
      );
    }

    console.log("LEME_SECRET_FORMATO_OK");

    if (!ip) {
      console.error("LEME_IP_INDISPONIVEL");

      return resposta(
        503,
        "Serviço temporariamente indisponível."
      );
    }

    let etapa = "ler_corpo";
    let ipHash = "";

    try {
      const body = await request.text();
      const encoder = new TextEncoder();

      if (!body || encoder.encode(body).byteLength > 4096) {
        return resposta(400, "Solicitação inválida.");
      }

      try {
        JSON.parse(body);
      } catch {
        return resposta(400, "Solicitação inválida.");
      }

      console.log("LEME_01_CORPO_OK");

      etapa = "importar_chave";

      const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(secret.trim()),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
      );

      etapa = "gerar_assinatura";

      const signature = await crypto.subtle.sign(
        "HMAC",
        key,
        encoder.encode(ip)
      );

      ipHash = Array.from(
        new Uint8Array(signature),
        b => b.toString(16).padStart(2, "0")
      ).join("");

      console.log("LEME_03_HMAC_OK");

      etapa = "conectar_supabase";

      console.log("LEME_04_FETCH_INICIO");

      const upstream = await fetch(LOGIN_URL, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-LEME-Internal": secret.trim(),
          "X-LEME-IP": ipHash
        },
        body: body,
        redirect: "manual"
      });

      if (upstream.status >= 300 && upstream.status < 400) {
        console.error("LEME_REDIRECT_BLOQUEADO", {
          status: upstream.status
        });

        return resposta(
          503,
          "Serviço temporariamente indisponível."
        );
      }

      console.log("LEME_05_FETCH_RESPOSTA", {
        status: upstream.status
      });

      etapa = "retornar_resposta";

      return new Response(upstream.body, {
        status: upstream.status,
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": "no-store"
        }
      });

    } catch (error) {
      let detalhe = "Erro desconhecido";

      if (error instanceof Error) {
        detalhe = error.message
          .replaceAll(secret.trim(), "[REDACTED]")
          .replaceAll(ip, "[REDACTED]");

        if (ipHash) {
          detalhe = detalhe.replaceAll(
            ipHash,
            "[REDACTED]"
          );
        }
      }

      console.error("LEME_06_ERRO", {
        etapa,
        tipo: error instanceof Error
          ? error.name
          : "UnknownError",
        detalhe: detalhe.slice(0, 500)
      });

      return resposta(
        503,
        "Serviço temporariamente indisponível."
      );
    }
  }
};
