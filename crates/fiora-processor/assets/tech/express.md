### Node frameworks
- route vs middleware ordering decides auth; a middleware registered after the route never runs
- express.static / sendFile path traversal; error responses can leak internals
- CORS reflect = credential theft
