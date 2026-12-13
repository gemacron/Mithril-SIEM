def mithril_branding(request):
    pending_count = 0
    dismissed_count = 0
    active_bans_count = 0
    online_nodes_count = 0
    user_perms = {}

    if request.user.is_authenticated:
        try:
            from apps.mitigation.models import BanCandidate, ActiveBan
            from apps.nodes.models import ProxyNode
            from apps.core.permissions import get_user_permissions

            pending_count = BanCandidate.objects.filter(status='PENDING').count()
            dismissed_count = BanCandidate.objects.filter(status='DISMISSED').count()
            active_bans_count = ActiveBan.objects.filter(is_active=True).count()
            online_nodes_count = ProxyNode.objects.filter(status='ONLINE').count()
            user_perms = get_user_permissions(request.user)
        except Exception:
            pass

    return {
        'MITHRIL_APP_NAME': 'Mithril SIEM',
        'MITHRIL_VERSION': '2.2.0',
        'pending_candidates_count': pending_count,
        'dismissed_candidates_count': dismissed_count,
        'active_bans_count': active_bans_count,
        'online_nodes_count': online_nodes_count,
        'user_perms': user_perms,
    }
