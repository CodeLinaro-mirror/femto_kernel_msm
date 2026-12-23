// SPDX-License-Identifier: GPL-2.0
/*
 * PTRACE_GETREGSET(NT_ARM_PAC_MASK) must derive the PAC bitmask from the
 * target task's active VA width rather than the tracer's or global native
 * vabits_actual: a 4KB P3S process uses 39-bit userspace VAs (PAC bits
 * 54:39, mask 0x007fff8000000000) while a native 16KB process keeps its
 * native 47-bit VA mask. Verify all tracer/tracee geometry pairs and
 * confirm stripping actual PAC-signed instruction and data pointers.
 */
#define _GNU_SOURCE

#include <asm/hwcap.h>
#include <asm/ptrace.h>
#include <elf.h>
#include <signal.h>
#include <sys/auxv.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include "kselftest_p3s.h"
#define P3S_HARNESS_DEFAULT_NATIVE 1
#define P3S_HARNESS_ROLE child_role
#include "p3s_harness.h"

#ifndef NT_ARM_PAC_MASK
#define NT_ARM_PAC_MASK		0x406
#endif

#define PAC_MASK_4KB_VA39	0x007fff8000000000ULL
#define PAC_MASK_16KB_VA47	0x007f800000000000ULL
#define PAC_MASK_LOW_4KB	0x00007f8000000000ULL

#define PAC_SAMPLES		64

struct tracee_samples {
	long page_size;
	uint64_t raw_insn[PAC_SAMPLES];
	uint64_t signed_insn[PAC_SAMPLES];
	uint64_t raw_data[PAC_SAMPLES];
	uint64_t signed_data[PAC_SAMPLES];
};

struct probe_result {
	long tracer_page_size;
	int ptrace_errno;
	size_t regset_len;
	struct user_pac_mask mask;
	struct tracee_samples samples;
};

static bool have_paca(void)
{
	return !!(getauxval(AT_HWCAP) & HWCAP_PACA);
}

static uint64_t pac_sign_insn(uint64_t ptr)
{
#ifdef __aarch64__
	asm volatile(".arch_extension pauth\n\t"
		     "paciza %0"
		     : "+r" (ptr));
#endif
	return ptr;
}

static uint64_t pac_sign_data(uint64_t ptr)
{
#ifdef __aarch64__
	asm volatile(".arch_extension pauth\n\t"
		     "pacdza %0"
		     : "+r" (ptr));
#endif
	return ptr;
}

static int run_tracee(int info_fd, int done_fd)
{
	struct tracee_samples samples;
	unsigned int i;
	char done;

	memset(&samples, 0, sizeof(samples));
	samples.page_size = getpagesize();
	if (!have_paca())
		return KSFT_SKIP;

	samples.raw_insn[0] = (uintptr_t)&run_tracee;
	samples.raw_data[0] = (uintptr_t)&samples;
	for (i = 1; i < PAC_SAMPLES; i++) {
		if (samples.page_size == PROCESS_PAGE_SIZE) {
			samples.raw_insn[i] = 0x100000ULL +
					      (uint64_t)i * PROCESS_PAGE_SIZE;
			samples.raw_data[i] = 0x200000ULL +
					      (uint64_t)i * PROCESS_PAGE_SIZE;
		} else {
			/* Set bits inside 46:39 to catch over-wide masks. */
			samples.raw_insn[i] = (1ULL << 42) +
					      (uint64_t)i * NATIVE_PAGE_SIZE;
			samples.raw_data[i] = (1ULL << 43) +
					      (uint64_t)i * NATIVE_PAGE_SIZE;
		}
	}

	for (i = 0; i < PAC_SAMPLES; i++) {
		samples.signed_insn[i] = pac_sign_insn(samples.raw_insn[i]);
		samples.signed_data[i] = pac_sign_data(samples.raw_data[i]);
	}

	if (!write_full(info_fd, &samples, sizeof(samples)))
		return KSFT_FAIL;

	/* Hold mm alive until the tracer detaches and closes done_fd. */
	(void)read(done_fd, &done, sizeof(done));

	return KSFT_PASS;
}

static bool wait_for_stop(pid_t child)
{
	int status;

	for (;;) {
		pid_t ret = waitpid(child, &status, 0);

		if (ret < 0) {
			if (errno == EINTR)
				continue;
			return false;
		}
		if (WIFSTOPPED(status))
			return true;
		return false;
	}
}

static bool probe_tracee(bool tracee_4kb, struct probe_result *res)
{
	int info[2] = { -1, -1 };
	int done[2] = { -1, -1 };
	struct iovec iov;
	bool attached = false;
	bool ok = false;
	pid_t child = -1;
	int status;
	int i;

	memset(res, 0, sizeof(*res));
	res->tracer_page_size = getpagesize();

	if (pipe(info) || pipe(done))
		goto out;

	child = fork();
	if (child < 0)
		goto out;

	if (!child) {
		char info_arg[16], done_arg[16];

		close(info[0]);
		close(done[1]);
		snprintf(info_arg, sizeof(info_arg), "%d", info[1]);
		snprintf(done_arg, sizeof(done_arg), "%d", done[0]);
		p3s_execl(tracee_4kb, NULL, "--tracee", info_arg, done_arg,
			  NULL);
		_exit(KSFT_FAIL);
	}

	close(info[1]);
	info[1] = -1;
	close(done[0]);
	done[0] = -1;

	if (!read_full(info[0], &res->samples, sizeof(res->samples)))
		goto out;

	if (ptrace(PTRACE_ATTACH, child, NULL, NULL)) {
		res->ptrace_errno = errno;
		goto out;
	}
	attached = true;

	if (!wait_for_stop(child))
		goto out;

	iov.iov_base = &res->mask;
	iov.iov_len = sizeof(res->mask);
	if (ptrace(PTRACE_GETREGSET, child, (void *)(uintptr_t)NT_ARM_PAC_MASK,
		   &iov)) {
		res->ptrace_errno = errno;
		goto out;
	}
	res->regset_len = iov.iov_len;

	if (ptrace(PTRACE_DETACH, child, NULL, NULL)) {
		res->ptrace_errno = errno;
		goto out;
	}
	attached = false;

	close(done[1]);
	done[1] = -1;

	while (waitpid(child, &status, 0) < 0) {
		if (errno != EINTR)
			goto out;
	}
	child = -1;
	ok = WIFEXITED(status) && WEXITSTATUS(status) == KSFT_PASS;

out:
	if (child > 0) {
		if (attached)
			ptrace(PTRACE_DETACH, child, NULL, NULL);
		kill(child, SIGKILL);
		while (waitpid(child, &status, 0) < 0 && errno == EINTR)
			;
	}
	for (i = 0; i < 2; i++) {
		if (info[i] >= 0)
			close(info[i]);
		if (done[i] >= 0)
			close(done[i]);
	}

	return ok;
}

static bool probe_via_4kb_tracer(bool tracee_4kb, struct probe_result *res)
{
	int pipefd[2] = { -1, -1 };
	bool ok = false;
	pid_t tracer = -1;
	int status = 0;

	memset(res, 0, sizeof(*res));

	if (pipe(pipefd))
		return false;

	tracer = fork();
	if (tracer < 0)
		goto out;

	if (!tracer) {
		char fd_arg[16];

		close(pipefd[0]);
		snprintf(fd_arg, sizeof(fd_arg), "%d", pipefd[1]);
		p3s_execl(true, NULL, "--tracer",
			  tracee_4kb ? "4kb" : "native", fd_arg, NULL);
		_exit(KSFT_FAIL);
	}

	close(pipefd[1]);
	pipefd[1] = -1;

	ok = read_full(pipefd[0], res, sizeof(*res));
	while (waitpid(tracer, &status, 0) < 0) {
		if (errno != EINTR) {
			ok = false;
			break;
		}
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != KSFT_PASS)
		ok = false;

out:
	if (pipefd[0] >= 0)
		close(pipefd[0]);
	if (pipefd[1] >= 0)
		close(pipefd[1]);

	return ok;
}

static int run_tracer_role(bool tracee_4kb, int out_fd)
{
	struct probe_result res;
	bool ok;

	if (!p3s_is_4kb_process())
		return KSFT_FAIL;
	ok = probe_tracee(tracee_4kb, &res);
	if (!write_full(out_fd, &res, sizeof(res)))
		return KSFT_FAIL;

	return ok ? KSFT_PASS : KSFT_FAIL;
}

static void verify_probe_result(struct __test_metadata *_metadata,
				long expected_tracer_page_size,
				bool tracee_4kb,
				const struct probe_result *res)
{
	uint64_t data_mask = res->mask.data_mask;
	uint64_t insn_mask = res->mask.insn_mask;
	uint64_t insn_union = 0;
	uint64_t data_union = 0;
	unsigned int i;

	ASSERT_EQ(expected_tracer_page_size, res->tracer_page_size);
	ASSERT_EQ(0, res->ptrace_errno);
	ASSERT_EQ(sizeof(res->mask), res->regset_len);
	ASSERT_EQ(tracee_4kb ? PROCESS_PAGE_SIZE : NATIVE_PAGE_SIZE,
		  res->samples.page_size);
	ASSERT_EQ(data_mask, insn_mask);

	if (tracee_4kb) {
		ASSERT_EQ(PAC_MASK_4KB_VA39, data_mask)
			TH_LOG("unexpected 4KB PAC mask 0x%016llx",
			       (unsigned long long)data_mask);
		ASSERT_EQ(PAC_MASK_4KB_VA39, insn_mask)
			TH_LOG("unexpected 4KB PAC mask 0x%016llx",
			       (unsigned long long)insn_mask);
	} else {
		ASSERT_EQ(PAC_MASK_16KB_VA47, insn_mask)
			TH_LOG("unexpected native PAC mask 0x%016llx",
			       (unsigned long long)insn_mask);
		ASSERT_EQ(0ULL, insn_mask & PAC_MASK_LOW_4KB);
	}

	for (i = 0; i < PAC_SAMPLES; i++) {
		uint64_t raw_i = res->samples.raw_insn[i];
		uint64_t sig_i = res->samples.signed_insn[i];
		uint64_t raw_d = res->samples.raw_data[i];
		uint64_t sig_d = res->samples.signed_data[i];
		uint64_t diff_i = sig_i ^ raw_i;
		uint64_t diff_d = sig_d ^ raw_d;

		ASSERT_EQ(0ULL, diff_i & ~insn_mask)
			TH_LOG("insn[%u] raw=%#llx sig=%#llx mask=%#llx",
			       i, (unsigned long long)raw_i,
			       (unsigned long long)sig_i,
			       (unsigned long long)insn_mask);
		ASSERT_EQ(0ULL, diff_d & ~data_mask)
			TH_LOG("data[%u] raw=%#llx sig=%#llx mask=%#llx",
			       i, (unsigned long long)raw_d,
			       (unsigned long long)sig_d,
			       (unsigned long long)data_mask);
		ASSERT_EQ(raw_i, sig_i & ~insn_mask);
		ASSERT_EQ(raw_d, sig_d & ~data_mask);

		insn_union |= diff_i;
		data_union |= diff_d;
	}

	ASSERT_NE(0ULL, insn_union);
	ASSERT_NE(0ULL, data_union);
	if (tracee_4kb) {
		ASSERT_NE(0ULL, insn_union & PAC_MASK_LOW_4KB);
		ASSERT_NE(0ULL, data_union & PAC_MASK_LOW_4KB);
	} else {
		ASSERT_EQ(0ULL, insn_union & PAC_MASK_LOW_4KB);
		ASSERT_EQ(0ULL, data_union & PAC_MASK_LOW_4KB);
	}

	TH_LOG("tracer=%ld tracee=%ld mask=%#llx insn=%#llx data=%#llx",
	       res->tracer_page_size, res->samples.page_size,
	       (unsigned long long)insn_mask,
	       (unsigned long long)insn_union, (unsigned long long)data_union);
}

TEST(native_tracer_4kb_tracee)
{
	struct probe_result res;

	if (!have_paca())
		SKIP(return, "HWCAP_PACA not available");

	ASSERT_TRUE(probe_tracee(true, &res))
		TH_LOG("probe failed (ptrace_errno=%d: %s)",
		       res.ptrace_errno, strerror(res.ptrace_errno));
	verify_probe_result(_metadata, NATIVE_PAGE_SIZE, true, &res);
}

TEST(native_tracer_native_tracee)
{
	struct probe_result res;

	if (!have_paca())
		SKIP(return, "HWCAP_PACA not available");

	ASSERT_TRUE(probe_tracee(false, &res))
		TH_LOG("probe failed (ptrace_errno=%d: %s)",
		       res.ptrace_errno, strerror(res.ptrace_errno));
	verify_probe_result(_metadata, NATIVE_PAGE_SIZE, false, &res);
}

TEST(four_kb_tracer_native_tracee)
{
	struct probe_result res;

	if (!have_paca())
		SKIP(return, "HWCAP_PACA not available");

	ASSERT_TRUE(probe_via_4kb_tracer(false, &res))
		TH_LOG("4KB tracer probe failed (ptrace_errno=%d: %s)",
		       res.ptrace_errno, strerror(res.ptrace_errno));
	verify_probe_result(_metadata, PROCESS_PAGE_SIZE, false, &res);
}

TEST(four_kb_tracer_4kb_tracee)
{
	struct probe_result res;

	if (!have_paca())
		SKIP(return, "HWCAP_PACA not available");

	ASSERT_TRUE(probe_via_4kb_tracer(true, &res))
		TH_LOG("4KB tracer probe failed (ptrace_errno=%d: %s)",
		       res.ptrace_errno, strerror(res.ptrace_errno));
	verify_probe_result(_metadata, PROCESS_PAGE_SIZE, true, &res);
}

static int child_role(int argc, char **argv)
{
	if (argc == 4 && !strcmp(argv[1], "--tracee"))
		return run_tracee(atoi(argv[2]), atoi(argv[3]));
	if (argc == 4 && !strcmp(argv[1], "--tracer"))
		return run_tracer_role(!strcmp(argv[2], "4kb"), atoi(argv[3]));

	return -1;
}

P3S_HARNESS_4KB_MAIN
