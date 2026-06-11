"""
ViralMe.ai — Core Database Schema
==================================
Multi-tenant relational architecture using SQLModel (SQLAlchemy + Pydantic).
Async engine backed by aiosqlite for local dev; swap DATABASE_URL for
asyncpg (Supabase Postgres) in staging/production.

Every table enforces tenant isolation via a non-nullable `user_id` column
indexed for efficient per-tenant query scoping.

OAuth tokens (oauth_access_token, oauth_refresh_token) are stored as
Fernet-encrypted ciphertext. Encryption/decryption is handled in
backend/security/token_vault.py — never store plaintext tokens.
"""

from __future__ import annotations

import enum
from datetime import datetime
from typing import Optional

from sqlmodel import Field, Relationship, SQLModel, Column, Index
import sqlalchemy as sa


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------


class SubscriptionStatus(str, enum.Enum):
    trial = "trial"
    active = "active"
    premium_override = "premium_override"  # God Mode — admin-granted
    cancelled = "cancelled"
    expired = "expired"


class Platform(str, enum.Enum):
    youtube = "youtube"
    meta = "meta"


class ProcessedStatus(str, enum.Enum):
    pending = "pending"
    processing = "processing"
    completed = "completed"
    failed = "failed"


class PublishStatus(str, enum.Enum):
    draft = "draft"
    approved = "approved"
    posting = "posting"
    published = "published"
    failed = "failed"


class TimeframeTag(str, enum.Enum):
    today = "today"
    yesterday = "yesterday"
    this_week = "this_week"
    this_month = "this_month"
    all_time = "all_time"


class TeamRole(str, enum.Enum):
    owner = "owner"
    editor = "editor"
    manager = "manager"
    viewer = "viewer"


class PublishTimingMode(str, enum.Enum):
    fixed = "fixed"
    window = "window"
    ai_optimal = "ai_optimal"


# ---------------------------------------------------------------------------
# Table 1 — User  (The Gatekeeper)
# ---------------------------------------------------------------------------


class User(SQLModel, table=True):
    """
    Central identity and subscription record.
    Every other table's user_id FK points here.

    - hashed_password: bcrypt hash; NULL until OTP registration completes.
    - trial_ends_at: set to (created_at + 7 days) on first insert.
    - god_mode_override: Admin Panel toggle; bypasses all subscription gates.
    - publish_daily_limit: creator-configurable throttle (default 2).
    - publish_timing_mode: fixed | window | ai_optimal.
    """

    __tablename__ = "users"

    id: Optional[int] = Field(default=None, primary_key=True)
    email: str = Field(
        sa_column=Column(sa.String, unique=True, nullable=False, index=True)
    )
    hashed_password: Optional[str] = Field(default=None, nullable=True)

    subscription_status: SubscriptionStatus = Field(
        default=SubscriptionStatus.trial,
        sa_column=Column(
            sa.Enum(SubscriptionStatus), nullable=False, index=True
        ),
    )
    trial_ends_at: Optional[datetime] = Field(default=None, nullable=True)
    god_mode_override: bool = Field(default=False, nullable=False)

    # LemonSqueezy billing references
    lemonsqueezy_customer_id: Optional[str] = Field(default=None, nullable=True)
    lemonsqueezy_subscription_id: Optional[str] = Field(default=None, nullable=True)

    # Publishing preferences
    publish_daily_limit: int = Field(default=2, nullable=False)
    publish_timing_mode: PublishTimingMode = Field(
        default=PublishTimingMode.window,
        sa_column=Column(sa.Enum(PublishTimingMode), nullable=False),
    )
    publish_time_fixed: Optional[str] = Field(
        default=None, nullable=True
    )  # "HH:MM" UTC
    publish_window_start: Optional[str] = Field(default=None, nullable=True)
    publish_window_end: Optional[str] = Field(default=None, nullable=True)

    # AI model preference
    preferred_ai_model: str = Field(default="gemini-2.5-flash", nullable=False)

    created_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(sa.DateTime, nullable=False, default=sa.func.now()),
    )
    updated_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(
            sa.DateTime,
            nullable=False,
            default=sa.func.now(),
            onupdate=sa.func.now(),
        ),
    )

    # Relationships
    channel_connections: list["ChannelConnection"] = Relationship(
        back_populates="user"
    )
    video_sources: list["VideoSource"] = Relationship(back_populates="user")
    clip_buffers: list["ClipBuffer"] = Relationship(back_populates="user")
    cached_metrics: list["CachedMetrics"] = Relationship(back_populates="user")
    team_seats: list["TeamSeat"] = Relationship(
        back_populates="workspace_owner",
        sa_relationship_kwargs={"foreign_keys": "[TeamSeat.workspace_owner_id]"},
    )


# ---------------------------------------------------------------------------
# Table 2 — ChannelConnection  (The Postman)
# ---------------------------------------------------------------------------


class ChannelConnection(SQLModel, table=True):
    """
    A social platform account connected via OAuth to a ViralMe user.

    SECURITY: oauth_access_token and oauth_refresh_token are stored as
    Fernet-encrypted ciphertext (AES-128-CBC). The raw token MUST NEVER
    be written to this column directly — always route through
    backend/security/token_vault.py:encrypt_token().

    One user may connect multiple accounts on the same platform (e.g.
    two YouTube channels) — no unique constraint on (user_id, platform).
    """

    __tablename__ = "channel_connections"

    __table_args__ = (
        Index("ix_channel_connections_user_id", "user_id"),
        Index("ix_channel_connections_platform", "platform"),
    )

    id: Optional[int] = Field(default=None, primary_key=True)

    # ── Multi-tenant FK ──────────────────────────────────────────────────────
    user_id: int = Field(foreign_key="users.id", nullable=False, index=True)

    platform: Platform = Field(
        sa_column=Column(sa.Enum(Platform), nullable=False)
    )

    # Encrypted OAuth tokens (Fernet ciphertext, base64-encoded strings)
    oauth_access_token: str = Field(nullable=False)
    oauth_refresh_token: Optional[str] = Field(default=None, nullable=True)
    token_expires_at: Optional[datetime] = Field(default=None, nullable=True)

    channel_name: str = Field(nullable=False)
    platform_channel_id: str = Field(nullable=False)

    # OAuth scopes granted (comma-separated)
    scopes: Optional[str] = Field(default=None, nullable=True)

    is_active: bool = Field(default=True, nullable=False)

    created_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(sa.DateTime, nullable=False, default=sa.func.now()),
    )
    updated_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(
            sa.DateTime,
            nullable=False,
            default=sa.func.now(),
            onupdate=sa.func.now(),
        ),
    )

    # Relationships
    user: Optional[User] = Relationship(back_populates="channel_connections")
    clip_buffers: list["ClipBuffer"] = Relationship(
        back_populates="channel_connection"
    )


# ---------------------------------------------------------------------------
# Table 3 — VideoSource  (The Miner)
# ---------------------------------------------------------------------------


class VideoSource(SQLModel, table=True):
    """
    A long-form YouTube video ingested into the processing pipeline.

    processed_status lifecycle:
        pending → processing → completed
                           └─→ failed  (retryable)

    raw_storage_path: Supabase Storage path to the downloaded source file.
    transcript_path:  Supabase Storage path to the Whisper JSON transcript.
    """

    __tablename__ = "video_sources"

    __table_args__ = (
        Index("ix_video_sources_user_id", "user_id"),
        Index("ix_video_sources_processed_status", "processed_status"),
    )

    id: Optional[int] = Field(default=None, primary_key=True)

    # ── Multi-tenant FK ──────────────────────────────────────────────────────
    user_id: int = Field(foreign_key="users.id", nullable=False, index=True)
    channel_connection_id: Optional[int] = Field(
        default=None, foreign_key="channel_connections.id", nullable=True
    )

    original_url: str = Field(nullable=False)
    youtube_video_id: Optional[str] = Field(
        default=None,
        sa_column=Column(sa.String, nullable=True, index=True),
    )
    title: Optional[str] = Field(default=None, nullable=True)
    description: Optional[str] = Field(default=None, nullable=True)
    duration: Optional[int] = Field(default=None, nullable=True)  # seconds
    thumbnail_url: Optional[str] = Field(default=None, nullable=True)

    processed_status: ProcessedStatus = Field(
        default=ProcessedStatus.pending,
        sa_column=Column(sa.Enum(ProcessedStatus), nullable=False, index=True),
    )

    # Supabase Storage paths
    raw_storage_path: Optional[str] = Field(default=None, nullable=True)
    transcript_path: Optional[str] = Field(default=None, nullable=True)

    # AI extraction state
    clip_extraction_status: ProcessedStatus = Field(
        default=ProcessedStatus.pending,
        sa_column=Column(sa.Enum(ProcessedStatus), nullable=False),
    )

    created_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(sa.DateTime, nullable=False, default=sa.func.now()),
    )
    updated_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(
            sa.DateTime,
            nullable=False,
            default=sa.func.now(),
            onupdate=sa.func.now(),
        ),
    )

    # Relationships
    user: Optional[User] = Relationship(back_populates="video_sources")
    clip_buffers: list["ClipBuffer"] = Relationship(back_populates="video_source")
    cached_metrics: list["CachedMetrics"] = Relationship(
        back_populates="video_source"
    )


# ---------------------------------------------------------------------------
# Table 4 — ClipBuffer  (The Miner & The Postman)
# ---------------------------------------------------------------------------


class ClipBuffer(SQLModel, table=True):
    """
    A processed short or medium clip extracted from a VideoSource.
    Serves as the shared handoff point between The Miner (produces clips)
    and The Postman (consumes clips for scheduled publishing).

    publish_status lifecycle:
        draft → approved → posting → published
             └──────────────────────→ failed  (retryable)

    storage_path_9_16: Supabase Storage path to the face-tracked, captioned,
                       9:16 aspect-ratio output file.
    caption_style:     JSON blob storing the creator's chosen preset
                       (font, color, animation).
    ai_virality_score: Gemini-assigned 0.0–1.0 virality confidence score.
    """

    __tablename__ = "clip_buffers"

    __table_args__ = (
        Index("ix_clip_buffers_user_id", "user_id"),
        Index("ix_clip_buffers_publish_status", "publish_status"),
        Index("ix_clip_buffers_scheduled_publish_time", "scheduled_publish_time"),
    )

    id: Optional[int] = Field(default=None, primary_key=True)

    # ── Multi-tenant FKs ─────────────────────────────────────────────────────
    user_id: int = Field(foreign_key="users.id", nullable=False, index=True)
    video_source_id: int = Field(
        foreign_key="video_sources.id", nullable=False, index=True
    )
    channel_connection_id: Optional[int] = Field(
        default=None, foreign_key="channel_connections.id", nullable=True
    )

    # Clip metadata
    title: Optional[str] = Field(default=None, nullable=True)
    description: Optional[str] = Field(default=None, nullable=True)
    hashtags: Optional[str] = Field(
        default=None, nullable=True
    )  # comma-separated
    clip_type: str = Field(default="short", nullable=False)  # "short" | "medium"
    start_time_seconds: Optional[float] = Field(default=None, nullable=True)
    end_time_seconds: Optional[float] = Field(default=None, nullable=True)

    # AI scoring
    ai_virality_score: Optional[float] = Field(default=None, nullable=True)
    ai_hook_strength: Optional[float] = Field(default=None, nullable=True)
    ai_emotion_tags: Optional[str] = Field(default=None, nullable=True)
    ai_summary: Optional[str] = Field(default=None, nullable=True)

    # Storage
    raw_clip_path: Optional[str] = Field(default=None, nullable=True)
    storage_path_9_16: Optional[str] = Field(
        default=None, nullable=True
    )  # face-tracked + captioned output

    # Caption customisation (JSON: {preset, font, color, animation_speed})
    caption_style: Optional[str] = Field(default=None, nullable=True)

    # Publishing
    publish_status: PublishStatus = Field(
        default=PublishStatus.draft,
        sa_column=Column(sa.Enum(PublishStatus), nullable=False, index=True),
    )
    platform: Optional[Platform] = Field(
        default=None,
        sa_column=Column(sa.Enum(Platform), nullable=True),
    )
    scheduled_publish_time: Optional[datetime] = Field(
        default=None, nullable=True, index=True
    )
    published_at: Optional[datetime] = Field(default=None, nullable=True)
    platform_post_id: Optional[str] = Field(default=None, nullable=True)
    publish_error: Optional[str] = Field(default=None, nullable=True)

    created_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(sa.DateTime, nullable=False, default=sa.func.now()),
    )
    updated_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(
            sa.DateTime,
            nullable=False,
            default=sa.func.now(),
            onupdate=sa.func.now(),
        ),
    )

    # Relationships
    user: Optional[User] = Relationship(back_populates="clip_buffers")
    video_source: Optional[VideoSource] = Relationship(back_populates="clip_buffers")
    channel_connection: Optional[ChannelConnection] = Relationship(
        back_populates="clip_buffers"
    )
    cached_metrics: list["CachedMetrics"] = Relationship(
        back_populates="clip_buffer"
    )


# ---------------------------------------------------------------------------
# Table 5 — CachedMetrics  (The Analyst)
# ---------------------------------------------------------------------------


class CachedMetrics(SQLModel, table=True):
    """
    Daily analytics snapshot for a published clip or source video.

    Written exclusively by the midnight UTC cron job (workers/analyst/scraper.py).
    Never updated mid-day — the cron checks `updated_at` to skip same-day
    re-fetches (idempotent upsert on (clip_buffer_id, timeframe_tag)).

    timeframe_tag determines aggregation window:
        today       → rolling since 00:00 UTC today
        yesterday   → fixed window of previous calendar day
        this_week   → Mon–Sun of current ISO week
        this_month  → 1st–last of current calendar month
        all_time    → cumulative since first publish

    clip_buffer_id is nullable: a row with clip_buffer_id=NULL and a
    valid video_source_id represents aggregate metrics for the parent video
    (sum of all its clips).
    """

    __tablename__ = "cached_metrics"

    __table_args__ = (
        Index("ix_cached_metrics_user_id", "user_id"),
        Index("ix_cached_metrics_clip_timeframe", "clip_buffer_id", "timeframe_tag"),
        # Idempotency constraint — one row per (clip, timeframe) per snapshot day
        sa.UniqueConstraint(
            "clip_buffer_id",
            "timeframe_tag",
            "snapshot_date",
            name="uq_metrics_clip_timeframe_date",
        ),
    )

    id: Optional[int] = Field(default=None, primary_key=True)

    # ── Multi-tenant FKs ─────────────────────────────────────────────────────
    user_id: int = Field(foreign_key="users.id", nullable=False, index=True)
    video_source_id: int = Field(
        foreign_key="video_sources.id", nullable=False, index=True
    )
    clip_buffer_id: Optional[int] = Field(
        default=None,
        foreign_key="clip_buffers.id",
        nullable=True,
        index=True,
    )

    # Aggregation window
    timeframe_tag: TimeframeTag = Field(
        sa_column=Column(sa.Enum(TimeframeTag), nullable=False, index=True)
    )
    snapshot_date: str = Field(
        nullable=False
    )  # ISO date string "YYYY-MM-DD" of when the snapshot was taken

    # Platform source of these metrics
    platform: Optional[Platform] = Field(
        default=None,
        sa_column=Column(sa.Enum(Platform), nullable=True),
    )

    # Core engagement metrics
    views: int = Field(default=0, nullable=False)
    likes: int = Field(default=0, nullable=False)
    shares: int = Field(default=0, nullable=False)
    comments: int = Field(default=0, nullable=False)
    saves: int = Field(default=0, nullable=False)
    retention_rate: Optional[float] = Field(
        default=None, nullable=True
    )  # 0.0–100.0 percent

    # Reach / impression data
    reach: int = Field(default=0, nullable=False)
    impressions: int = Field(default=0, nullable=False)

    # Raw API payload for auditability and future metric expansion
    raw_payload: Optional[str] = Field(
        default=None, nullable=True
    )  # JSON string

    updated_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(
            sa.DateTime,
            nullable=False,
            default=sa.func.now(),
            onupdate=sa.func.now(),
        ),
    )

    # Relationships
    user: Optional[User] = Relationship(back_populates="cached_metrics")
    video_source: Optional[VideoSource] = Relationship(
        back_populates="cached_metrics"
    )
    clip_buffer: Optional[ClipBuffer] = Relationship(
        back_populates="cached_metrics"
    )


# ---------------------------------------------------------------------------
# Table 6 — TeamSeat  (The Gatekeeper — multi-seat collaboration)
# ---------------------------------------------------------------------------


class TeamSeat(SQLModel, table=True):
    """
    Collaborative access to a workspace owned by another user.

    Creator Pro plan: hard cap of 2 seats beyond owner (1 editor + 1 manager).
    Enforced via the DB UNIQUE constraint on (workspace_owner_id, seat_slot).

    Agency plan: unlimited seats; seat_slot is NULL; custom_role_label
    provides the free-text display name shown in the team settings UI.
    """

    __tablename__ = "team_seats"

    __table_args__ = (
        Index("ix_team_seats_workspace_owner_id", "workspace_owner_id"),
        Index("ix_team_seats_member_user_id", "member_user_id"),
        # Enforces 1-per-slot for Creator Pro (seat_slot is NULL for Agency)
        sa.UniqueConstraint(
            "workspace_owner_id",
            "seat_slot",
            name="uq_team_seat_slot",
        ),
    )

    id: Optional[int] = Field(default=None, primary_key=True)

    # ── Multi-tenant FKs ─────────────────────────────────────────────────────
    workspace_owner_id: int = Field(
        foreign_key="users.id", nullable=False, index=True
    )
    member_user_id: Optional[int] = Field(
        default=None,
        foreign_key="users.id",
        nullable=True,
        index=True,
    )

    # Canonical role for permission checks
    role: TeamRole = Field(
        sa_column=Column(sa.Enum(TeamRole), nullable=False)
    )

    # Agency only: free-text label e.g. "Lead Editor", "Campaign Manager"
    custom_role_label: Optional[str] = Field(default=None, nullable=True)

    # Creator Pro only: 'editor' or 'manager' — enforces 1-per-slot via UQ
    seat_slot: Optional[str] = Field(
        default=None,
        sa_column=Column(
            sa.String,
            nullable=True,
            sa.CheckConstraint(
                "seat_slot IS NULL OR seat_slot IN ('editor', 'manager')",
                name="ck_seat_slot_values",
            ),
        ),
    )

    invite_email: Optional[str] = Field(default=None, nullable=True)
    invite_accepted: bool = Field(default=False, nullable=False)
    invited_at: datetime = Field(
        default_factory=datetime.utcnow,
        sa_column=Column(sa.DateTime, nullable=False, default=sa.func.now()),
    )
    accepted_at: Optional[datetime] = Field(default=None, nullable=True)

    # Relationships
    workspace_owner: Optional[User] = Relationship(
        back_populates="team_seats",
        sa_relationship_kwargs={"foreign_keys": "[TeamSeat.workspace_owner_id]"},
    )
