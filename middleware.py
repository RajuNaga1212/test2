# bookings/middleware.py
from django.contrib.auth import login
from django.contrib.auth.models import User
from rest_framework.authtoken.models import Token

class AdminAutoLoginMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # Skip middleware for non-admin paths
        if request.path.startswith('/admin/'):
            # Check for token in headers or cookies
            auth_token = (
                request.headers.get('Authorization', '').split(' ')[-1] or
                request.COOKIES.get('admin_token')
            )
            
            if auth_token:
                try:
                    token = Token.objects.get(key=auth_token)
                    if token.user.is_staff:
                        login(request, token.user)
                except Token.DoesNotExist:
                    pass
        
        return self.get_response(request)