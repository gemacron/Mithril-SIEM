from django.urls import path
from . import views

app_name = 'reports'

urlpatterns = [
    path('', views.reports_index_view, name='index'),
    path('historical/', views.historical_reports_view, name='historical'),
    path('charts/', views.charts_dashboard_view, name='charts'),
    path('historical/trigger-rollup/', views.trigger_rollup_view, name='trigger_rollup'),
    path('export/csv/', views.export_csv_view, name='export_csv'),
    path('export/json/', views.export_json_view, name='export_json'),
    path('export/jsonl/', views.export_ml_jsonl_view, name='export_ml_jsonl'),
]
