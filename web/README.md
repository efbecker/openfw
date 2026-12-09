# openfw-web

Backend FastAPI + UI (Jinja2/HTMX), executado como `openfw-web` (sem root) atrás do Apache2.
Implementação: Fase 2.

| Diretório | Conteúdo |
|---|---|
| `openfw_web/api/` | API REST `/api/v1` (inclui `/metrics` read-only e `/stream` SSE) |
| `openfw_web/auth/` | login local/LDAPS, TOTP, RBAC, sessões stateless |
| `openfw_web/portal/` | portal de autoatendimento WireGuard (usuários do AD) |
| `openfw_web/templates/` | páginas Jinja2 (tema Dark NOC / Light, branding dinâmico) |
| `openfw_web/static/` | JS/CSS vendorizados (HTMX, Alpine.js, MapLibre, ECharts) |
