### 序列化/编解码
- 反序列化入口（pickle/marshal/yaml.load/ObjectInputStream/XStream/Fastjson autoType/Jackson enableDefaultTyping）= RCE 面
- Protobuf/Thrift 生成代码之外的手工解析、Any 类型展开、动态消息 = 注入面
- 二次序列化：对象落库后再读回的路径常绕过入口校验
