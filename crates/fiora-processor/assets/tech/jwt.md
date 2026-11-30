### 认证/令牌框架
- JWT: alg=none / 密钥混淆(RS256→HS256) / kid 注入 / 过期与签发校验缺失
- OAuth: redirect_uri 未锚定、state 缺失、code 重放
- Session: 固定会话、cookie 属性缺失、登出不吊销
- 权限注解/中间件的顺序问题（先路由后鉴权）
