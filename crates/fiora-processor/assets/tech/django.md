### Python frameworks
- Django: mark_safe / |safe bypasses auto-escaping; raw() and extra() are injection sinks
- Flask/Jinja: |safe and Markup; FastAPI: Depends() is the auth boundary — endpoints without it are public
- open redirects via next= parameters
