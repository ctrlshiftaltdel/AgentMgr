"""Independent Hub human decision authentication, session, and service package (Issue #174 / P1H-A).

Strictly isolated from legacy ``/admin/governance/...`` (``app.security.approval``)
and B1 admin sessions (``app.api.admin_auth``): separate path prefix
(``/decisions``), separate OIDC/IdP configuration, separate signing context and
cookie name, separate ``chan_hub_<binding_id>`` confirmation identity refs, and
no fallback or redirect from legacy governance routes.
"""
