from sqlalchemy import create_engine, event, inspect
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import settings


class Base(DeclarativeBase):
    pass


is_sqlite = settings.database_url.startswith("sqlite")
connect_args = {"check_same_thread": False, "timeout": 30} if is_sqlite else {}

engine = create_engine(
    settings.database_url,
    connect_args=connect_args,
    pool_pre_ping=True,
)


if is_sqlite:
    @event.listens_for(engine, "connect")
    def set_sqlite_pragmas(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)



def initialize_schema(bind=engine) -> None:
    with bind.begin() as connection:
        if connection.dialect.name == "sqlite":
            # Serialize the schema check and migration across simultaneous starters.
            connection.exec_driver_sql("BEGIN IMMEDIATE")
        Base.metadata.create_all(bind=connection)
        columns = inspect(connection).get_columns("joesandbox_submissions")
        if not any(column["name"] == "submission_id" for column in columns):
            connection.exec_driver_sql(
                "ALTER TABLE joesandbox_submissions ADD COLUMN submission_id VARCHAR(128)"
            )
        if not any(column["name"] == "service_url" for column in columns):
            connection.exec_driver_sql(
                "ALTER TABLE joesandbox_submissions ADD COLUMN service_url TEXT"
            )
        files_columns = inspect(connection).get_columns("files")
        if not any(column["name"] == "details_token" for column in files_columns):
            connection.exec_driver_sql("ALTER TABLE files ADD COLUMN details_token VARCHAR(128)")
        connection.exec_driver_sql(
            "CREATE UNIQUE INDEX IF NOT EXISTS ix_files_details_token ON files (details_token)"
        )
