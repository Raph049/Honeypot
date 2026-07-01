from sqlalchemy import create_engine, pool
from sqlalchemy.orm import sessionmaker, declarative_base
import os
from . import db_config  # Import the optimizations

DB_PATH = os.environ.get("DB_PATH", os.path.join(os.path.dirname(os.path.dirname(__file__)), "honeypot.sqlite"))
SQLALCHEMY_DATABASE_URL = f"sqlite:///{DB_PATH}"

engine = create_engine(
    SQLALCHEMY_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=pool.QueuePool,
    pool_size=20,
    max_overflow=30,
    pool_timeout=60,
    pool_pre_ping=True
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

def get_db():
	db = SessionLocal()
	try:
		yield db
	finally:
		db.close()
