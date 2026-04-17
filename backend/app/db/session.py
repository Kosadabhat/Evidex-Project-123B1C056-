from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
import os
from dotenv import load_dotenv
import time
import sys

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")

if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL environment variable is required")

# Create engine with connection pooling and health checks
engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True,      # Verify connections before using them
    pool_recycle=3600,       # Recycle connections after 1 hour
    pool_size=5,             # Number of connections to maintain
    max_overflow=10,         # Maximum overflow connections
    echo=False               # Set to True for SQL debugging
)

# Test database connection with retry logic
def test_database_connection(max_retries=3, retry_delay=2):
    """Test database connection with retry logic"""
    for attempt in range(1, max_retries + 1):
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            print(f"✅ Database connection successful")
            return True
        except Exception as e:
            if attempt < max_retries:
                print(f"⚠️  Database connection failed (attempt {attempt}/{max_retries}): {e}")
                print(f"   Retrying in {retry_delay} seconds...")
                time.sleep(retry_delay)
            else:
                print(f"❌ Database connection failed after {max_retries} attempts: {e}")
                print("   Please check your DATABASE_URL and ensure PostgreSQL is running.")
                sys.exit(1)
    return False

# Test connection at startup
test_database_connection()

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)