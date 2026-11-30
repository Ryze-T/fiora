### Kubernetes 控制面/多集群
- CRD spec 字段若直驱 client 构造/网络/凭据消费 = 集群冒充与 SSRF（先核 RBAC 谁能建该 CRD）
- 控制面读取 Secret（kubeconfig/token/证书）是信任根：读取面、外发面、日志回显都要追
- admission webhook：TLS 校验跳过、CA 注入、failurePolicy=Ignore 绕过、webhook 逻辑直接信 request 内容
- 传播策略（PropagationPolicy/Override）：低权用户可控模板字段（privileged/hostPath/SA）扩散到成员集群 = 容器接管
- aggregated apiserver/聚合代理：impersonation、用系统凭据代成员集群读数据 = 跨集群越权
- remotecommand/pod exec/attach = 容器内 shell；目标 pod/namespace 可控即接管
- informer 缓存键来自队列 key 时非 IDOR；但来自用户请求的对象名/命名空间要核越权
- pprof/metrics/healthz 调试端口默认 0.0.0.0 = 未鉴权信息面
