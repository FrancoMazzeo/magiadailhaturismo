const LOGIN_URL =
  "https://sdojltyaccolilpmwktc.supabase.co/functions/v1/leme-login";

const REGISTRO_PROPRIETARIO_URL =
  "https://sdojltyaccolilpmwktc.supabase.co/functions/v1/leme-registro-proprietario";

const REGISTRO_EQUIPE_URL =
  "https://sdojltyaccolilpmwktc.supabase.co/functions/v1/leme-registro-equipe";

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

    let destino;
    let operacao;

    if (url.pathname === "/api/login") {
      destino = LOGIN_URL;
      operacao = "LOGIN";

    } else if (
      url.pathname === "/api/registro-proprietario"
    ) {
      destino = REGISTRO_PROPRIETARIO_URL;
      operacao = "REGISTRO_PROPRIETARIO";

    } else if (
      url.pathname === "/api/registro-equipe"
    ) {
      destino = REGISTRO_EQUIPE_URL;
      operacao = "REGISTRO_EQUIPE";

    } else {
      return env.ASSETS.fetch(request);
    }

    if (url.hostname !== "useleme.app.br") {
      return resposta(403, "Origem não autorizada.");
    }

    if (request.method !== "POST") {
      return resposta(405, "Método não permitido.");
    }

    const origin = request.headers.get("Origin");

    if (
      origin &&
      origin !== "https://useleme.app.br"
    ) {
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

    if (!ip) {
      console.error("LEME_IP_INDISPONIVEL");

      return resposta(
        503,
        "Serviço temporariamente indisponível."
      );
    }

    let etapa = "ler_corpo";

    try {
      const encoder = new TextEncoder();
      const decoder = new TextDecoder();

      const reader = request.body?.getReader();

      if (!reader) {
        return resposta(400, "Solicitação inválida.");
      }

      let body = "";
      let bytes = 0;

      while (true) {
        const { done, value } = await reader.read();

        if (done) break;

        bytes += value.byteLength;

        if (bytes > 4096) {
          await reader.cancel();

          return resposta(
            413,
            "Solicitação muito grande."
          );
        }

        body += decoder.decode(
          value,
          { stream: true }
        );
      }

      body += decoder.decode();

      if (!body) {
        return resposta(400, "Solicitação inválida.");
      }

      try {
        JSON.parse(body);
      } catch {
        return resposta(400, "Solicitação inválida.");
      }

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

      const ipHash = Array.from(
        new Uint8Array(signature),
        b => b.toString(16).padStart(2, "0")
      ).join("");

      etapa = "conectar_supabase";

      const upstream = await fetch(destino, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-LEME-Internal": secret.trim(),
          "X-LEME-IP": ipHash
        },
        body: body,
        redirect: "manual"
      });

      if (
        upstream.status >= 300 &&
        upstream.status < 400
      ) {
        console.error("LEME_REDIRECT_BLOQUEADO", {
          operacao,
          status: upstream.status
        });

        return resposta(
          503,
          "Serviço temporariamente indisponível."
        );
      }

      console.log("LEME_API_RESPOSTA", {
        operacao,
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
      console.error("LEME_API_ERRO", {
        operacao,
        etapa,
        tipo: error instanceof Error
          ? error.name
          : "UnknownError"
      });

      return resposta(
        503,
        "Serviço temporariamente indisponível."
      );
    }
  }
};
