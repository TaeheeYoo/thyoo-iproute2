/* SPDX-License-Identifier: GPL-2.0-or-later */
/* iplink_vknod.c	vknod device support: a pair of devices with no NIC
 *		and a GPU between them, each end an engine of its own
 *
 * Authors:	Taehee Yoo <ap420073@gmail.com>
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/if_link.h>

#include "utils.h"
#include "ip_common.h"

static void print_explain(struct link_util *lu, FILE *f)
{
	fprintf(f,
		"Usage: ... %s id ID [ cus CUS ] peer [ name NAME ] [ <options> ]\n"
		"\n"
		"ID: the GPU's knod id\n"
		"CUS: the GPU's CUs each end runs on; half of the free ones\n"
		"     each if not given\n"
		"peer: the other end: what one end sends, the other's GPU engine\n"
		"      receives and its program sees\n",
		lu->id);
}

/* The rest of the line is the peer's, as veth takes it. */
static int vknod_parse_peer(int argc, char **argv, struct nlmsghdr *n)
{
	unsigned int ifi_flags, ifi_change, ifi_index;
	struct ifinfomsg *ifm, *peer_ifm;
	struct rtattr *data;
	char *type = NULL;
	int err;

	ifm = NLMSG_DATA(n);
	ifi_flags = ifm->ifi_flags;
	ifi_change = ifm->ifi_change;
	ifi_index = ifm->ifi_index;
	ifm->ifi_flags = 0;
	ifm->ifi_change = 0;
	ifm->ifi_index = 0;

	data = addattr_nest(n, 1024, IFLA_VKNOD_PEER);
	n->nlmsg_len += sizeof(struct ifinfomsg);

	err = iplink_parse(argc - 1, argv + 1, (struct iplink_req *)n, &type);
	if (err < 0)
		return err;
	if (type)
		duparg("type", argv[err]);

	peer_ifm = RTA_DATA(data);
	peer_ifm->ifi_index = ifm->ifi_index;
	peer_ifm->ifi_flags = ifm->ifi_flags;
	peer_ifm->ifi_change = ifm->ifi_change;
	ifm->ifi_flags = ifi_flags;
	ifm->ifi_change = ifi_change;
	ifm->ifi_index = ifi_index;

	addattr_nest_end(n, data);
	return 0;
}

static int vknod_parse_opt(struct link_util *lu, int argc, char **argv,
			   struct nlmsghdr *n)
{
	__u32 id, cus;

	while (argc > 0) {
		if (strcmp(*argv, "id") == 0) {
			NEXT_ARG();
			if (get_u32(&id, *argv, 0))
				invarg("invalid id", *argv);
			addattr32(n, 1024, IFLA_VKNOD_ID, id);
		} else if (strcmp(*argv, "cus") == 0) {
			NEXT_ARG();
			if (get_u32(&cus, *argv, 0) || !cus)
				invarg("invalid cus", *argv);
			addattr32(n, 1024, IFLA_VKNOD_CUS, cus);
		} else if (strcmp(*argv, "peer") == 0) {
			return vknod_parse_peer(argc, argv, n);
		} else if (strcmp(*argv, "help") == 0) {
			print_explain(lu, stderr);
			return -1;
		} else {
			fprintf(stderr, "%s: unknown option \"%s\"?\n",
				lu->id, *argv);
			print_explain(lu, stderr);
			return -1;
		}
		argc--;
		argv++;
	}
	return 0;
}

static void vknod_print_opt(struct link_util *lu, FILE *f, struct rtattr *tb[])
{
	if (!tb)
		return;
	if (tb[IFLA_VKNOD_ID])
		print_uint(PRINT_ANY, "id", "id %u ",
			   rta_getattr_u32(tb[IFLA_VKNOD_ID]));
	if (tb[IFLA_VKNOD_CUS])
		print_uint(PRINT_ANY, "cus", "cus %u ",
			   rta_getattr_u32(tb[IFLA_VKNOD_CUS]));
}

static void vknod_print_help(struct link_util *lu, int argc, char **argv,
			     FILE *f)
{
	print_explain(lu, f);
}

struct link_util vknod_link_util = {
	.id		= "vknod",
	.maxattr	= IFLA_VKNOD_MAX,
	.parse_opt	= vknod_parse_opt,
	.print_opt	= vknod_print_opt,
	.print_help	= vknod_print_help,
};
