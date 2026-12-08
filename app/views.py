
from django.shortcuts import render, redirect
from django.contrib.auth import authenticate, login
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.utils.http import url_has_allowed_host_and_scheme


def user_login(request):

    if request.user.is_authenticated:
        return redirect('dashboard')

    next_url = request.POST.get('next') or request.GET.get('next', '')

    if request.method == 'POST':

        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '')

        if not username or not password:
            messages.error(request, 'Please enter username and password.')

        else:

            user = authenticate(
                request,
                username=username,
                password=password
            )

            if user is not None and user.is_active:

                login(request, user)

                # Remember Me
                if request.POST.get('remember') == 'on':
                    request.session.set_expiry(1209600)
                else:
                    request.session.set_expiry(0)

                # Safe redirect
                if next_url and url_has_allowed_host_and_scheme(
                    next_url,
                    allowed_hosts={request.get_host()},
                    require_https=request.is_secure()
                ):
                    return redirect(next_url)

                return redirect('dashboard')

            else:
                messages.error(
                    request,
                    'Invalid username or password.'
                )

    return render(
        request,
        'login.html',
        {'next_url': next_url}
    )


@login_required
def dashboard(request):
    return render(request, 'dashboard.html')
