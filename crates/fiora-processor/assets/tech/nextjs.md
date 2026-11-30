### Next.js
- middleware.ts is NOT sufficient auth: handlers must check auth themselves
- Server Actions are public POST endpoints
- JSON embedded in <script> needs XSS escaping; search params are untrusted
- cache tags can leak across tenants
