import os


class Settings:
    secret_key: str = os.getenv("AEGIS_SECRET_KEY", "dev-only-change-in-prod")
    algorithm: str = "HS256"
    access_token_minutes: int = 60
    database_url: str = os.getenv("AEGIS_DATABASE_URL", "sqlite:///./aegisauth.db")


settings = Settings()