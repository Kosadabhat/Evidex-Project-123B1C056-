"""Recreate database tables with updated schema"""
from app.db.session import engine
from app.db.models import Base

print("Dropping all tables...")
Base.metadata.drop_all(bind=engine)

print("Creating all tables with updated schema...")
Base.metadata.create_all(bind=engine)

print("✅ Database schema recreated successfully!")

from sqlalchemy import inspect
inspector = inspect(engine)
print('\nAudit_logs columns:')
cols = inspector.get_columns('audit_logs')
for col in cols:
    print(f'  {col["name"]}: {col["type"]}')
