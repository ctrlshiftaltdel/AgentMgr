"""受信治理决策页面（Issue #114；ADR-011 §3.6、§3.7）。

本包提供「确认 / 审批」受信页面的服务端实现：Nextcloud OAuth 授权码 + PKCE
（方案 B）身份核验、受信页面会话、决策人比对与受信页面决定入口。路由与模板
在 ``app.api.admin_governance`` / ``app/api/templates/governance_*.html``。

设计边界（不得放宽）
--------------------

* **只实现方案 B**（OAuth 授权码 + PKCE S256，公共客户端、无客户端秘密）。
  不实现降级方案 A（同源会话转交）或 C（应用密码二次输入）；配置缺失时
  fail closed（页面返回稳定 503 错误），绝不回落到其它认证方式或现有管理
  后台会话。
* **一次性身份核验**：授权码只用于向配置的令牌端点换取访问令牌；访问令牌
  只用于经 ``#109`` 适配器与 ``#110`` 的 ``resolve_actor_from_nextcloud``
  做**一次**上游回验。授权码、访问令牌、刷新令牌、PKCE verifier 均不落库、
  不进日志、不进审计、不进会话 cookie；**刷新令牌立即丢弃**（令牌响应里
  即使携带 ``refresh_token`` 也不读取、不保存）。
* **不发起任何 MCP 工具调用、不请求 ``offline_access``**（授权请求固定
  ``scope=mcp``；令牌请求不带 ``scope``）。
* **连接记录提示**：每次核验会在决策人的 Nextcloud 个人设置「Your connected
  clients」留下一条带刷新令牌的连接记录；页面提示用户自行点该客户端的
  「Revoke」，AgentMgr 不代为撤销（ADR-011 §3.7、§10 第 1 项）。
* **会话绑定主体**：核验成功后签发专用签名 cookie（与后台 ``admin_auth``
  会话隔离、使用专用签名密钥，不复用内部令牌），载荷只含员工 ID、治理主体
  引用与渠道绑定 ID；每次请求重读数据库复核员工、绑定与主体状态。
* **进程内一次性存储**：``state``/PKCE verifier、CSRF 一次性令牌保存在
  进程内带 TTL 的存储中，一次性使用、用后即删。**多进程 / 多实例部署需要
  粘性会话（或把该存储替换为共享存储）**；单进程部署无此限制。重启后未完成
  的授权流程全部失效（fail closed）。

状态与持久化
------------

* 本包不新增数据表、不新增依赖；身份核验与决定审计复用既有 ``audit_events``
  （只增不改）。
* 受信页面只调用既有服务层入口 ``app.tasks.service.confirm_task``（内部
  ``satisfy_confirmation(channel="web")``）与 ``record_approval``，不自行实现
  状态迁移、TTL/哈希/重放校验或职责分离判定。
"""

from __future__ import annotations
