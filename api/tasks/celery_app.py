"""Celery app configuration — broker, result backend, task routes."""

from celery import Celery

from api.config import settings

# include= forces the worker to import api.tasks.audit_task at startup so
# run_audit registers. autodiscover_tasks(["api.tasks"]) was silently broken:
# it looks for a nonexistent api.tasks.tasks submodule (related_name="tasks"
# is appended to each listed package), leaving the worker with zero tasks.
app = Celery("ia-forense-api", include=["api.tasks.audit_task"])

app.conf.update(
    broker_url=settings.celery_broker_url,
    result_backend=settings.celery_result_backend,
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,  # Re-deliver if worker crashes mid-task
    worker_prefetch_multiplier=1,  # One task at a time (heavy tasks)
)
