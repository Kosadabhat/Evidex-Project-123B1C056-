"""Add details column to audit_logs table"""
from app.db.session import engine
from sqlalchemy import text

with engine.connect() as conn:
    conn.execute(text('ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS details TEXT'))
    conn.commit()

print('✅ Column "details" added to audit_logs table')

from sqlalchemy import inspect
inspector = inspect(engine)
print('\nAudit_logs columns:')
cols = inspector.get_columns('audit_logs')
for col in cols:
    print(f'  {col["name"]}: {col["type"]}')
