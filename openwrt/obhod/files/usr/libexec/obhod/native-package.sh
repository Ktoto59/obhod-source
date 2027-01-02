#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Shared by the installer and LuCI. Only the selected, pinned asset is loaded.
# The caller supplies native_catalog, work, manager and the package-lib helpers.
select_native_package() {
	detect_core_platform
	case "$manager:$compat_release" in apk:25.12|opkg:24.10) ;;
		*) die 'Нет проверенного пакета Native для этого выпуска OpenWrt. Выберите sing-box.' ;;
	esac
	case "$1" in full|router) native_profile=$1 ;; *) die 'Недопустимая сборка Native.' ;; esac
	[ -r "$native_catalog" ] || die 'Каталог Native не установлен.'
	awk -v m="$manager" -v a="$compat_arch" -v p="$native_profile" '
		$1==m && $2==a && $3==p {
			n++
			if(NF!=8 || $4 !~ /^obhod-core-native[-_][a-zA-Z0-9_.-]+$/ ||
			   length($5)!=64 || $5 !~ /^[0-9a-f]+$/ || length($8)!=64 || $8 !~ /^[0-9a-f]+$/ ||
			   $6 !~ /^[1-9][0-9]*$/ || $6 < 1024 || $6 > 67108864 ||
			   $7 !~ /^[1-9][0-9]*$/ || $7 < 1024 || $7 > 134217728) exit 1
			print $4, $5, $6, $7, $8
		}
		END { if(n!=1) exit 1 }' "$native_catalog" > "$work/native-selection" ||
		die 'Для этой архитектуры и сборки нет пакета Native. Выберите полное ядро или sing-box.'
	read -r native_asset native_hash native_bytes native_installed_bytes native_exe_hash < "$work/native-selection"
	case "$manager:$native_asset" in apk:*.apk|opkg:*.ipk) ;; *) die 'Неверный формат пакета Native.' ;; esac
	native_url="https://github.com/Ktoto59/obhod-releases/releases/download/openwrt-v0.1.22/$native_asset"
	printf 'Obhod Native · %s · %s\n' "$compat_arch" "$native_profile"
}

prepare_native_package() {
	# The offline copy is optional, and is subject to the same byte and SHA checks.
	if [ -n "${native_local:-}" ] && [ -f "$native_local/$native_asset" ]; then
		native_file="$native_local/$native_asset"
	else
		read_resources
		[ "$tmp_free" -ge "$(((native_bytes+1023)/1024+2048))" ] || die 'В /tmp недостаточно места для пакета Native.'
		native_file="$work/$native_asset"
		uclient-fetch -q -T 120 -O "$native_file" "$native_url" || die 'Не удалось загрузить пакет Native. Сохранённый выбор ядра не изменён.'
	fi
	[ "$(wc -c < "$native_file")" -eq "$native_bytes" ] || die 'Неожиданный размер пакета Native.'
	native_actual=$(sha256sum "$native_file") || die 'Не удалось проверить пакет Native.'
	[ "${native_actual%% *}" = "$native_hash" ] || die 'Контрольная сумма пакета Native не совпала.'
}

install_native_package() {
	if [ "$manager" = apk ]; then
		apk --no-network --simulate add --allow-untrusted "$native_file" || die 'APK отклонил пакет Native.'
		apk --no-network add --allow-untrusted "$native_file" || die 'Не удалось установить Native.'
	else
		opkg --noaction install "$native_file" || die 'opkg отклонил пакет Native.'
		opkg install "$native_file" || die 'Не удалось установить Native.'
	fi
	[ -x /usr/bin/obhod-core ] || die 'Native не установлен.'
	native_actual=$(sha256sum /usr/bin/obhod-core) || die 'Не удалось проверить установленное ядро.'
	[ "${native_actual%% *}" = "$native_exe_hash" ] || die 'Установлено другое ядро Native. Проверьте версии пакетов.'
	rm -f /var/run/obhod/native-version-key /var/run/obhod/native-capabilities
}
