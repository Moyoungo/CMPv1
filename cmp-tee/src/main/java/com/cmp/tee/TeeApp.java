package com.cmp.tee;

import static spark.Spark.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * Minimal TEE HTTP app.
 * 仅提供一个 /ping 接口，保证编译运行；实际业务计算可之后再挂到新的路由上。
 */
public final class TeeApp {
    private static final ObjectMapper M = new ObjectMapper();

    public static void main(String[] args) {
        // 端口可通过 -Dtee.port=9090 指定
        int port = Integer.parseInt(System.getProperty("tee.port", "9090"));
        port(port);

        post("/ping", (req, res) -> {
            res.type("application/json");
            ObjectNode out = M.createObjectNode();
            out.put("ok", true);
            return M.writerWithDefaultPrettyPrinter().writeValueAsString(out);
        });
    }

    // 如果你后续要从 TEE 返回签名或做排序，可以直接调用 TeeSign.canonical(...) / signB64(...)
    static byte[] canonical(JsonNode node) throws Exception {
        return TeeSign.canonical(node);
    }
}
