#!/bin/sh
# Tests files/l2dns6rw.init with procd, UCI and logger stubs.

set -eu

TEST_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PROJECT_DIR=$(CDPATH= cd -- "$TEST_DIR/.." && pwd)

TEST_DEVICES=
TEST_DNS_SERVERS=
TEST_VERBOSE=0
TEST_VALID=1
PROCD_OPENED=0
PROCD_COMMAND=
PROCD_RESPAWN=
LOG_MESSAGES=
CALLS=

config_load()
{
	return 0
}

# dhcp sections are listed in TEST_DHCP_SECTIONS; option OPTION of section
# SECTION is TEST_DHCP_<SECTION>_<OPTION>, and network.<IFACE>.device is
# TEST_NETWORK_<IFACE>_device. Stub variables are prefixed stub_ so they do
# not hide the caller's (the real config_get sets the caller's variable).
config_get()
{
	local stub_value

	case "$3" in
		device) stub_value=$TEST_DEVICES ;;
		dns_server) stub_value=$TEST_DNS_SERVERS ;;
		*) eval "stub_value=\${TEST_DHCP_${2}_$3-}" ;;
	esac
	[ -n "$stub_value" ] || stub_value=${4-}
	eval "$1=\$stub_value"
}

config_foreach()
{
	local stub_section

	for stub_section in $TEST_DHCP_SECTIONS; do
		"$1" "$stub_section"
	done
}

uci_get()
{
	eval "printf '%s' \"\${TEST_NETWORK_${2}_$3-}\""
}

config_get_bool()
{
	eval "$1=\$TEST_VERBOSE"
}

uci_validate_section()
{
	[ "$TEST_VALID" -eq 1 ]
}

logger()
{
	LOG_MESSAGES="$LOG_MESSAGES $*"
}

procd_open_instance()
{
	PROCD_OPENED=1
}

procd_set_param()
{
	local name="$1"
	shift
	[ "$name" = command ] && PROCD_COMMAND="$*"
	[ "$name" = respawn ] && PROCD_RESPAWN="$*"
	return 0
}

procd_append_param()
{
	local name="$1"
	shift
	[ "$name" = command ] && PROCD_COMMAND="$PROCD_COMMAND $*"
	return 0
}

procd_close_instance()
{
	return 0
}

procd_add_reload_trigger()
{
	RELOAD_TRIGGERS="$*"
}

# rc.common's stop, and the daemon as detach() runs it.
stop()
{
	CALLS="$CALLS stop"
}

fake_daemon()
{
	CALLS="$CALLS daemon $*"
}

. "$PROJECT_DIR/files/l2dns6rw.init"
PROG=fake_daemon

fail()
{
	printf 'FAIL %s\n' "$1" >&2
	exit 1
}

expect_contains()
{
	case "$1" in
		*"$2"*) ;;
		*) fail "$3" ;;
	esac
}

reset_test_state()
{
	TEST_DEVICES=
	TEST_DNS_SERVERS=
	TEST_VERBOSE=0
	TEST_VALID=1
	PROCD_OPENED=0
	PROCD_COMMAND=
	PROCD_RESPAWN=
	LOG_MESSAGES=
	CALLS=
	RELOAD_TRIGGERS=
	for variable in $(set | sed -n 's/^\(TEST_\(DHCP\|NETWORK\)_[A-Za-z0-9_]*\)=.*/\1/p'); do
		unset "$variable"
	done
	TEST_DHCP_SECTIONS=
}

# Starts the service with device l2vl0 and the dhcp sections the caller set
# up; fails ($2) unless the daemon's command is "-i l2vl0" followed by $1.
expect_ra()
{
	TEST_DEVICES='l2vl0'
	PROCD_COMMAND=
	start_service || fail "start_service returned an error ($2)"
	[ "$PROCD_COMMAND" = "fake_daemon -i l2vl0$1" ] || fail "$2: $PROCD_COMMAND"
}

# One dhcp section lan on br-lan with ra $1 and dhcpv6 $2 ("-": unset).
lan_section()
{
	reset_test_state
	TEST_DHCP_SECTIONS='lan'
	TEST_NETWORK_lan_device=br-lan
	[ "$1" = - ] || TEST_DHCP_lan_ra=$1
	[ "$2" = - ] || TEST_DHCP_lan_dhcpv6=$2
}

reset_test_state
if start_service; then
	fail "a missing device started the service"
fi
[ "$PROCD_OPENED" -eq 0 ] || fail "a missing device opened a procd instance"
expect_contains "$LOG_MESSAGES" "required option main.device is missing" \
	"a missing device did not log the required-option error"

reset_test_state
TEST_DEVICES='l2vl0 vxlan2'
TEST_DNS_SERVERS='fd00::53 2001:db8::53'
TEST_VERBOSE=1
start_service || fail "start_service returned an error"
[ "$PROCD_COMMAND" = "fake_daemon -i l2vl0 -i vxlan2 -d fd00::53 -d 2001:db8::53 -v" ] || \
	fail "devices, DNS servers and verbose were not passed to the daemon: $PROCD_COMMAND"
[ "$PROCD_RESPAWN" = "3600 5 5" ] || fail "unexpected respawn parameters: $PROCD_RESPAWN"
[ -z "$LOG_MESSAGES" ] || fail "a valid configuration logged: $LOG_MESSAGES"

reset_test_state
TEST_DEVICES='l2vl0'
start_service || fail "start_service returned an error"
[ "$PROCD_COMMAND" = "fake_daemon -i l2vl0" ] || \
	fail "automatic mode passed more than the device: $PROCD_COMMAND"

reset_test_state
TEST_DEVICES='l2vl0'
TEST_DNS_SERVERS='invalid'
TEST_VALID=0
if start_service; then
	fail "an invalid configuration started the service"
fi
[ "$PROCD_OPENED" -eq 0 ] || fail "an invalid configuration opened a procd instance"
expect_contains "$LOG_MESSAGES" "must hold IPv6 addresses" \
	"an invalid configuration did not log the validation error"

# RA flags by ra and dhcpv6 mode, as odhcpd advertises them.
lan_section server -
expect_ra " -r br-lan=M0O1" "ra server without ra_flags is not other-config"
[ -z "$LOG_MESSAGES" ] || fail "valid RA flags logged: $LOG_MESSAGES"
lan_section server relay
TEST_DHCP_lan_ra_flags='managed-config other-config'
expect_ra " -r br-lan=M1O1" "ra server did not pass its ra_flags"
lan_section server server
TEST_DHCP_lan_ra_flags='none'
expect_ra " -r br-lan=M0O0" "ra_flags none was not M0O0"
lan_section server -
TEST_DHCP_lan_ra_flags='home-agent managed-config'
expect_ra " -r br-lan=M1O0" "home-agent was not ignored"
lan_section relay relay
TEST_DHCP_lan_ra_flags='none'
expect_ra " -r br-lan=learn" "ra and dhcpv6 relay did not learn upstream's flags"
lan_section relay server
expect_ra " -r br-lan=M0O1" "ra relay without dhcpv6 relay did not use ra_flags"
lan_section relay -
TEST_DHCP_lan_ra_flags='managed-config'
expect_ra " -r br-lan=M1O0" "ra relay with dhcpv6 unset did not use ra_flags"
lan_section hybrid server
expect_ra " -r br-lan=learn" "ra hybrid did not learn its run-time flags"
lan_section disabled server
TEST_DHCP_lan_ra_flags='managed-config other-config'
expect_ra "" "ra disabled was passed; a bridge without -r gets M0O0"
lan_section - -
expect_ra "" "ra unset (odhcpd: disabled) was passed; a bridge without -r gets M0O0"

# As in odhcpd, an unknown ra_flags word ends the list.
lan_section server -
TEST_DHCP_lan_ra_flags='managed-config bogus other-config'
expect_ra " -r br-lan=M1O0" "an unknown ra_flags word did not end the list"
expect_contains "$LOG_MESSAGES" "dhcp.lan.ra_flags has unknown value 'bogus'" "an unknown ra_flags word was not logged"

# The device of the section's interface option; sections without a device are skipped.
reset_test_state
TEST_DHCP_SECTIONS='lan6 wan guest'
TEST_DHCP_lan6_interface=lan
TEST_DHCP_lan6_ra=server
TEST_NETWORK_lan_device=br-lan
TEST_DHCP_wan_ra=server
TEST_DHCP_guest_ra=relay
TEST_DHCP_guest_dhcpv6=relay
TEST_NETWORK_guest_device=br-guest
expect_ra " -r br-lan=M0O1 -r br-guest=learn" "sections were not mapped to their interface devices"

reset_test_state
service_triggers
[ "$RELOAD_TRIGGERS" = "l2dns6rw dhcp network" ] || fail "the service does not reload on dhcp and network changes: $RELOAD_TRIGGERS"

reset_test_state
detach
[ "$CALLS" = " stop daemon -D" ] || fail "detach did not stop the service, then run the daemon with -D: $CALLS"

# Every datatype the script validates with must exist in OpenWrt's libvalidate
# (ubox validate.c): with an unknown one, validate_data prints an error that
# rc.common evaluates as shell code, and start aborts with a syntax error.
LIBVALIDATE_TYPES=" or and not neg list min max range minlength maxlength rangelength integer \
uinteger float ufloat bool string hexstring ip4addr ip6addr ipaddr cidr4 cidr6 cidr netmask4 \
netmask6 ipmask4 ipmask6 ipmask port portrange macaddr uciname wpakey wepkey hostname host \
network phonedigit directory device file regex uci "
specs=$(sed -n '/uci_validate_section/,/; then/p' "$PROJECT_DIR/files/l2dns6rw.init" | grep -o "'[a-z_]*:[^']*'")
[ -n "$specs" ] || fail "no uci_validate_section datatypes found in the init script"
for type in $(printf '%s\n' "$specs" | sed "s/^'[a-z_]*://; s/'\$//" | grep -oE '[a-z][a-z0-9]*'); do
	case "$LIBVALIDATE_TYPES" in
		*" $type "*) ;;
		*) fail "datatype $type is not known to OpenWrt's validate_data" ;;
	esac
done

printf 'PASS init script: devices, DNS servers, RA flags, validation, datatypes and detach\n'
