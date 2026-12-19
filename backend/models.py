
from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    DateTime,
    ForeignKey,
    JSON
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from database import Base


class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)

    filename = Column(String(255), nullable=False)
    language = Column(String(50), nullable=False)

    total_findings = Column(Integer, default=0, nullable=False)

    scanner = Column(String(50), default="Semgrep", nullable=False)

    created_at = Column(
        DateTime(timezone=True),
        server_default=func.now()
    )

    findings = relationship(
        "Finding",
        back_populates="scan",
        cascade="all, delete-orphan"
    )


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, index=True)

    scan_id = Column(
        Integer,
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False
    )

    rule_id = Column(String(255), nullable=False)
    name = Column(String(255), nullable=False)
    severity = Column(String(30), nullable=False)

    file = Column(String(255), nullable=False)
    line = Column(Integer, nullable=False)

    description = Column(Text)
    recommendation = Column(Text)

    cwe = Column(JSON)
    code_snippet = Column(Text)

    scan = relationship(
        "Scan",
        back_populates="findings"
    )
