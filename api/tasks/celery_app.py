"""Celery app configuration — broker, result backend, task routes."""

from celery import Celery

from api.config import settings

app = Celery("ia-forense-api")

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

# Auto-discover tasks in the tasks module
app.autodiscover_tasks(["api.tasks"])
