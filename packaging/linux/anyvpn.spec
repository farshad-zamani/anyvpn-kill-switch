%global debug_package %{nil}
%global _build_id_links none
%global __os_install_post %{nil}

Name:           anyvpn-kill-switch
Version:        %{version}
Release:        1
Summary:        VPN kill switch for any VPN or proxy
License:        MIT
URL:            https://github.com/farshad-zamani/anyvpn-kill-switch
Vendor:         CloudTart (https://cloudtart.com)
Requires:       nftables
Requires:       iproute
Recommends:     curl
Recommends:     libnotify
Recommends:     polkit
Recommends:     wireguard-tools

%description
Keeps the computer online only while its public IP address is one you
accepted, and cuts the Internet the moment it changes.

%install
cp -a %{stage}/. %{buildroot}/

%files
/usr/bin/anyvpn
/usr/lib/systemd/system/anyvpn.service
/usr/share/applications/anyvpn.desktop
/usr/share/icons/hicolor/256x256/apps/anyvpn.png
%dir /usr/share/doc/anyvpn-kill-switch
/usr/share/doc/anyvpn-kill-switch/copyright

%post
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || :
	systemctl enable anyvpn.service >/dev/null 2>&1 || :
	# an update keeps protecting: the new service takes over the rules
	systemctl restart anyvpn.service || :
fi
echo "AnyVPN Kill Switch is installed. Open its window with:  anyvpn ui   (commands: anyvpn help)"

%preun
if [ "$1" = 0 ]; then
	if [ -d /run/systemd/system ]; then
		systemctl disable --now anyvpn.service >/dev/null 2>&1 || :
	fi
	# nothing of the program may keep blocking after it is gone
	anyvpn cleanup || :
fi

%postun
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || :
fi
