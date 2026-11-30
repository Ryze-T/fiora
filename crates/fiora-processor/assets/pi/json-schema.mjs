// fiora 注入的 pi 扩展：把最终回答约束成 JSON Schema（structured output）。
//
// 为什么需要它：判定会话要求模型输出一个嵌套很深的 JSON 对象。部分模型
// （实测 mimo-v2.6-pro）靠 prompt 约束时约 30% 的回复括号错位，修复轮也常救不回来。
// OpenAI 兼容的 `response_format: json_schema` 在解码期保证合法 JSON，从根上消除这类错误。
//
// 为什么不能全局开：实测同一模型在 JSON 模式下**不再发出 tool_calls**（把工具调用写成
// 文本）。判定会话必须先 read/grep 追代码再作答，所以不能在模型还想读文件时就套上 schema。
//
// 注入时机：只在「模型自己已经给出最终回答」的那一轮之后才注入——即上一条 assistant
// 消息 stopReason=stop（没有工具调用）。此时模型已经读完代码、正要写最终答案，再套
// schema 不会截断它的读码过程。
// （早先版本按「出现过工具结果」注入，实测会在模型只 find/ls 了路径、还没 read 的时候就
// 锁死输出，逼它用占位符填 JSON——4/12 个会话因此给出空锚点的垃圾条目。）
//
// 用法：pi --extension <本文件> …，schema 通过环境变量 FIORA_JSON_SCHEMA 传入。
// 未设置该变量时扩展是空操作。
export default function (pi) {
  const raw = process.env.FIORA_JSON_SCHEMA;
  if (!raw) return;
  let schema;
  try {
    schema = JSON.parse(raw);
  } catch (e) {
    process.stderr.write(`fiora json-schema: FIORA_JSON_SCHEMA is not valid JSON: ${e.message}\n`);
    return;
  }
  pi.on("before_provider_request", async (ev) => {
    const p = ev.payload;
    if (!p || typeof p !== "object") return p;
    // 最后一条 assistant 消息没有 tool_calls = 模型已经写完最终回答。
    // 但那一轮本身还没被约束（否则它发不出工具调用），所以这里约束的是**下一次**
    // 请求——也就是修复轮/续写轮，它只需要重发 JSON。
    if (process.env.FIORA_JSON_SCHEMA_FROM_START === "1") {
      p.response_format = {
        type: "json_schema",
        json_schema: { name: "fiora_verdict", strict: true, schema },
      };
      return p;
    }
    const msgs = Array.isArray(p.messages) ? p.messages : [];
    const lastAssistant = [...msgs].reverse().find((m) => m && m.role === "assistant");
    const finishedTextTurn =
      lastAssistant &&
      Array.isArray(lastAssistant.content) &&
      !lastAssistant.tool_calls?.length &&
      lastAssistant.content.some((b) => b && b.type === "text" && b.text && b.text.trim());
    if (!finishedTextTurn) return p;
    p.response_format = {
      type: "json_schema",
      json_schema: { name: "fiora_verdict", strict: true, schema },
    };
    return p;
  });
}
