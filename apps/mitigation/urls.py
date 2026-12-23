from django.urls import path
from . import views

app_name = 'mitigation'

urlpatterns = [
    path('candidates/', views.candidates_list_view, name='candidates'),
    path('dismissed/', views.dismissed_candidates_list_view, name='dismissed_candidates'),
    path('candidates/<int:candidate_id>/inspect/', views.candidate_inspect_api_view, name='inspect_candidate'),
    path('candidates/<int:candidate_id>/approve/', views.approve_candidate_view, name='approve_candidate'),
    path('candidates/<int:candidate_id>/dismiss/', views.dismiss_candidate_view, name='dismiss_candidate'),
    path('active-bans/', views.active_bans_list_view, name='active_bans'),
    path('active-bans/revoke-all/', views.revoke_all_bans_view, name='revoke_all_bans'),
    path('active-bans/flush-status/', views.flush_status_api_view, name='flush_status_api'),
    path('active-bans/<int:ban_id>/inspect/', views.ban_inspect_api_view, name='inspect_ban'),
    path('active-bans/<int:ban_id>/revoke/', views.revoke_ban_view, name='revoke_ban'),
    path('ban-ip/', views.manual_ban_ip_view, name='manual_ban_ip'),
    path('api/sync-bans/', views.api_node_sync_bans, name='api_node_sync_bans'),
]
