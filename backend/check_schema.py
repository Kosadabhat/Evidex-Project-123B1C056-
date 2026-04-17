"""Check database schema"""
from app.db.session import engine
from sqlalchemy import inspect

inspector = inspect(engine)
print('Tables:')
for table_name in inspector.get_table_names():
    print(f'  - {table_name}')

print('\nAudit_logs columns:')
cols = inspector.get_columns('audit_logs')
for col in cols:
    print(f'  {col["name"]}: {col["type"]}')
