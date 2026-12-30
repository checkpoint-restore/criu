#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>

#include "zdtmtst.h"

const char *test_doc = "Check that routes over links without a carrier are restored";
const char *test_author = "B Srinivas Reddy <sriniv4sreddy@gmail.com>";

static const char *name = "netns_route_linkdown";

static int run(const char *cmd)
{
	if (system(cmd)) {
		pr_err("%s failed\n", cmd);
		return -1;
	}
	return 0;
}

/*
 * A bridge has no carrier once its last port is gone, like docker0 with no
 * containers running. The kernel would zero its address at that point, which
 * can't be restored, so give it one like docker does.
 */
static int add_bridge(int i)
{
	char cmd[512];

	ssprintf(cmd,
		 "ip link add br%d type bridge && ip link set br%d address 02:00:00:00:00:0%d && "
		 "ip addr add 10.9.%d.1/24 dev br%d && ip link set br%d up && "
		 "ip link add port%d type veth peer name peer%d && ip link set port%d master br%d && "
		 "ip link set port%d up && ip link set peer%d up && ip link del port%d",
		 i, i, i, i, i, i, i, i, i, i, i, i, i);

	return run(cmd);
}

int main(int argc, char **argv)
{
	char cmd[512];
	int i;

	test_init(argc, argv);

	/* An earlier flavor leaves these behind, owned by another user */
	unlink("netns_route_linkdown.pre");
	unlink("netns_route_linkdown.post");

	if (add_bridge(1) || add_bridge(2))
		return 1;

	if (run("ip route add 10.77.0.0/16 via 10.9.1.2") ||
	    run("ip route add 10.78.0.0/16 nexthop via 10.9.1.2 dev br1 nexthop via 10.9.2.2 dev br2"))
		return 1;

	/* Wait until both connected routes, the route and both next hops are marked */
	for (i = 0; i < 100; i++) {
		if (!system("test $(ip route | grep -c linkdown) -ge 5"))
			break;
		usleep(100000);
	}
	if (i == 100) {
		pr_err("The routes are not marked as linkdown\n");
		return 1;
	}

	snprintf(cmd, sizeof(cmd), "ip route > %s.pre", name);
	if (run(cmd))
		return 1;

	test_daemon();
	test_waitsig();

	/* The kernel sets linkdown on its own, compare the routes without it */
	snprintf(cmd, sizeof(cmd),
		 "ip route > %s.post && sed -i 's/ linkdown//g' %s.pre %s.post && diff -u %s.pre %s.post 1>&2", name,
		 name, name, name, name);
	if (run(cmd)) {
		fail("Routes differ");
		return 1;
	}

	pass();
	return 0;
}
