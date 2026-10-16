// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * m_psp.c		PSP encryption action
 */

#include <stdio.h>
#include "utils.h"
#include "tc_util.h"
#include "tc_common.h"
#include <linux/tc_act/tc_psp.h>

static void explain(void)
{
	fprintf(stderr,
		"Usage: psp encap assoc ASSOC_ID dst_ip ADDR [src_ip ADDR] [tos TOS]\n"
		"                 [ttl TTL] [CONTROL] [index INDEX]\n"
		"       psp decap [CONTROL] [index INDEX]\n"
		"       psp index INDEX\n"
		"where:\n"
		"\tASSOC_ID := ID of a Tx association, from PSP netlink assoc-add\n"
		"\tADDR := outer IPv4 or IPv6 address: send the packet to a PSP\n"
		"\t        tunnel device (ip link add DEV type psp) next\n"
		"\tencap is offload only: it requires skip_sw\n"
		"\tdecap takes no association: match the packets with flower\n"
		"\tpsp_spi, psp_ver and psp_dev\n"
		"\tCONTROL := reclassify | pipe | drop | continue | pass |\n"
		"\t           goto chain <CHAIN_INDEX> | jump <JUMP_COUNT>\n");
}

static void usage(void)
{
	explain();
	exit(-1);
}

static int psp_set_action(__u32 *action, __u32 a)
{
	if (*action && *action != a) {
		fprintf(stderr, "psp: only one of \"encap\" and \"decap\"\n");
		return -1;
	}
	*action = a;
	return 0;
}

static int parse_psp(const struct action_util *a, int *argc_p, char ***argv_p,
		     int tca_id, struct nlmsghdr *n)
{
	struct tc_psp p = { 0 };
	bool assoc_set = false;
	__u32 action = 0;
	char **argv = *argv_p;
	struct rtattr *tail;
	int argc = *argc_p;
	inet_prefix src = { .family = AF_UNSPEC };
	inet_prefix dst = { .family = AF_UNSPEC };
	int tos = -1, ttl = -1;
	__u32 assoc;

	if (strcmp(*argv, "psp") != 0)
		return -1;
	NEXT_ARG();

	while (argc > 0) {
		if (strcmp(*argv, "encap") == 0) {
			if (psp_set_action(&action, TCA_PSP_ACT_ENCAP))
				return -1;
		} else if (strcmp(*argv, "decap") == 0) {
			if (psp_set_action(&action, TCA_PSP_ACT_DECAP))
				return -1;
		} else if (strcmp(*argv, "assoc") == 0) {
			NEXT_ARG();
			if (assoc_set)
				duparg("assoc", *argv);
			if (get_u32(&assoc, *argv, 0)) {
				fprintf(stderr, "psp: Illegal \"assoc\"\n");
				return -1;
			}
			assoc_set = true;
		} else if (strcmp(*argv, "src_ip") == 0) {
			NEXT_ARG();
			if (src.family != AF_UNSPEC)
				duparg("src_ip", *argv);
			get_addr(&src, *argv, AF_UNSPEC);
			if (src.family != AF_INET && src.family != AF_INET6)
				invarg("invalid address", *argv);
		} else if (strcmp(*argv, "dst_ip") == 0) {
			NEXT_ARG();
			if (dst.family != AF_UNSPEC)
				duparg("dst_ip", *argv);
			get_addr(&dst, *argv, AF_UNSPEC);
			if (dst.family != AF_INET && dst.family != AF_INET6)
				invarg("invalid address", *argv);
		} else if (strcmp(*argv, "tos") == 0) {
			__u8 v;

			NEXT_ARG();
			if (tos >= 0)
				duparg("tos", *argv);
			if (get_u8(&v, *argv, 0)) {
				fprintf(stderr, "psp: Illegal \"tos\"\n");
				return -1;
			}
			tos = v;
		} else if (strcmp(*argv, "ttl") == 0) {
			__u8 v;

			NEXT_ARG();
			if (ttl >= 0)
				duparg("ttl", *argv);
			if (get_u8(&v, *argv, 0)) {
				fprintf(stderr, "psp: Illegal \"ttl\"\n");
				return -1;
			}
			ttl = v;
		} else if (strcmp(*argv, "help") == 0) {
			usage();
		} else {
			break;
		}
		NEXT_ARG_FWD();
	}

	parse_action_control_dflt(&argc, &argv, &p.action, false, TC_ACT_PIPE);

	if (argc && strcmp(*argv, "index") == 0) {
		NEXT_ARG();
		if (get_u32(&p.index, *argv, 10)) {
			fprintf(stderr, "psp: Illegal \"index\"\n");
			return -1;
		}
		NEXT_ARG_FWD();
	}

	/* index alone references an existing action */
	if (!p.index && !action) {
		fprintf(stderr, "psp: \"encap\" or \"decap\" required\n");
		usage();
	}
	if (action == TCA_PSP_ACT_ENCAP && !assoc_set) {
		fprintf(stderr, "psp: \"encap\" requires \"assoc\"\n");
		usage();
	}
	if (action == TCA_PSP_ACT_ENCAP && dst.family == AF_UNSPEC) {
		fprintf(stderr, "psp: \"encap\" requires \"dst_ip\"\n");
		usage();
	}
	if ((assoc_set || src.family != AF_UNSPEC || dst.family != AF_UNSPEC ||
	     tos >= 0 || ttl >= 0) && action != TCA_PSP_ACT_ENCAP) {
		fprintf(stderr,
			"psp: \"assoc\", \"src_ip\", \"dst_ip\", \"tos\" and \"ttl\" require \"encap\"\n");
		usage();
	}

	tail = addattr_nest(n, MAX_MSG, tca_id);
	addattr_l(n, MAX_MSG, TCA_PSP_PARMS, &p, sizeof(p));
	if (action)
		addattr32(n, MAX_MSG, TCA_PSP_ACTION, action);
	if (assoc_set)
		addattr32(n, MAX_MSG, TCA_PSP_ASSOC_ID, assoc);
	if (src.family == AF_INET)
		addattr_l(n, MAX_MSG, TCA_PSP_ENC_IPV4_SRC, src.data, 4);
	else if (src.family == AF_INET6)
		addattr_l(n, MAX_MSG, TCA_PSP_ENC_IPV6_SRC, src.data, 16);
	if (dst.family == AF_INET)
		addattr_l(n, MAX_MSG, TCA_PSP_ENC_IPV4_DST, dst.data, 4);
	else if (dst.family == AF_INET6)
		addattr_l(n, MAX_MSG, TCA_PSP_ENC_IPV6_DST, dst.data, 16);
	if (tos >= 0)
		addattr8(n, MAX_MSG, TCA_PSP_ENC_TOS, tos);
	if (ttl >= 0)
		addattr8(n, MAX_MSG, TCA_PSP_ENC_TTL, ttl);
	addattr_nest_end(n, tail);

	*argc_p = argc;
	*argv_p = argv;
	return 0;
}

static int print_psp(const struct action_util *au, FILE *f, struct rtattr *arg)
{
	struct rtattr *tb[TCA_PSP_MAX + 1];
	struct tc_psp *p;

	print_string(PRINT_ANY, "kind", "%s ", "psp");
	if (!arg)
		return 0;

	parse_rtattr_nested(tb, TCA_PSP_MAX, arg);
	if (!tb[TCA_PSP_PARMS]) {
		fprintf(stderr, "Missing psp parameters\n");
		return -1;
	}
	p = RTA_DATA(tb[TCA_PSP_PARMS]);
	if (tb[TCA_PSP_ACTION]) {
		__u32 action = rta_getattr_u32(tb[TCA_PSP_ACTION]);

		switch (action) {
		case TCA_PSP_ACT_ENCAP:
			print_string(PRINT_ANY, "psp_action", "%s", "encap");
			break;
		case TCA_PSP_ACT_DECAP:
			print_string(PRINT_ANY, "psp_action", "%s", "decap");
			break;
		default:
			print_string(PRINT_JSON, "psp_action", NULL, "unknown");
			print_uint(PRINT_FP, NULL, "action %u", action);
		}
	}
	if (tb[TCA_PSP_ASSOC_ID])
		print_uint(PRINT_ANY, "assoc", " assoc %u",
			   rta_getattr_u32(tb[TCA_PSP_ASSOC_ID]));
	if (tb[TCA_PSP_ENC_IPV4_SRC])
		print_string(PRINT_ANY, "src_ip", " src_ip %s",
			     rt_addr_n2a_rta(AF_INET, tb[TCA_PSP_ENC_IPV4_SRC]));
	if (tb[TCA_PSP_ENC_IPV6_SRC])
		print_string(PRINT_ANY, "src_ip", " src_ip %s",
			     rt_addr_n2a_rta(AF_INET6, tb[TCA_PSP_ENC_IPV6_SRC]));
	if (tb[TCA_PSP_ENC_IPV4_DST])
		print_string(PRINT_ANY, "dst_ip", " dst_ip %s",
			     rt_addr_n2a_rta(AF_INET, tb[TCA_PSP_ENC_IPV4_DST]));
	if (tb[TCA_PSP_ENC_IPV6_DST])
		print_string(PRINT_ANY, "dst_ip", " dst_ip %s",
			     rt_addr_n2a_rta(AF_INET6, tb[TCA_PSP_ENC_IPV6_DST]));
	if (tb[TCA_PSP_ENC_TOS] && rta_getattr_u8(tb[TCA_PSP_ENC_TOS]))
		print_0xhex(PRINT_ANY, "tos", " tos %#llx",
			    rta_getattr_u8(tb[TCA_PSP_ENC_TOS]));
	if (tb[TCA_PSP_ENC_TTL] && rta_getattr_u8(tb[TCA_PSP_ENC_TTL]))
		print_uint(PRINT_ANY, "ttl", " ttl %u",
			   rta_getattr_u8(tb[TCA_PSP_ENC_TTL]));

	print_action_control(" ", p->action, "");

	print_nl();
	print_uint(PRINT_ANY, "index", "\t index %u", p->index);
	print_int(PRINT_ANY, "ref", " ref %d", p->refcnt);
	print_int(PRINT_ANY, "bind", " bind %d", p->bindcnt);

	if (show_stats && tb[TCA_PSP_TM]) {
		struct tcf_t *tm = RTA_DATA(tb[TCA_PSP_TM]);

		print_tm(tm);
	}
	print_nl();
	return 0;
}

struct action_util psp_action_util = {
	.id = "psp",
	.parse_aopt = parse_psp,
	.print_aopt = print_psp,
};
