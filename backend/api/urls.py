from django.urls import path
from .views import GitHubWebhookView, ScanCallbackView, ScanSubmitView, ScanStatusView

urlpatterns = [
    path('webhook/github/', GitHubWebhookView.as_view(), name='github-webhook'),
    path('scan/callback/', ScanCallbackView.as_view(), name='scan-callback'),
    path('scan/', ScanSubmitView.as_view(), name='scan-submit'),
    path('status/<str:task_id>/', ScanStatusView.as_view(), name='scan-status'),
]