// SPDX-License-Identifier: GPL-2.0
#include <linux/acpi.h>
#include <linux/completion.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/gpio/consumer.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/io-64-nonatomic-lo-hi.h>
#include <linux/irq.h>
#include <linux/irqdesc.h>
#include <linux/irq_work.h>
#include <linux/kthread.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/platform_device.h>
#include <linux/pm.h>
#include <linux/sched/signal.h>
#include <linux/signal.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/wait.h>

static u8 pm_fake_write_done_storage;
static u8 pm_fake_read_done_storage;
#define PM_FAKE_WRITE_DONE ((struct gpio_desc *)&pm_fake_write_done_storage)
#define PM_FAKE_READ_DONE  ((struct gpio_desc *)&pm_fake_read_done_storage)

struct pm_gpio_log {
	atomic_t write_low;
	atomic_t read_low;
	atomic_t high_calls;
};

static struct pm_gpio_log *active_gpio_log;

static void pm_test_gpiod_set_value_cansleep(struct gpio_desc *desc, int value)
{
	struct pm_gpio_log *log = READ_ONCE(active_gpio_log);

	if (!log || !desc)
		return;
	if (value) {
		atomic_inc(&log->high_calls);
		return;
	}
	if (desc == PM_FAKE_WRITE_DONE)
		atomic_inc(&log->write_low);
	else if (desc == PM_FAKE_READ_DONE)
		atomic_inc(&log->read_low);
}

#undef module_platform_driver
#define module_platform_driver(driver)
#define gpiod_set_value_cansleep(desc, val) pm_test_gpiod_set_value_cansleep((desc), (val))
#include "sil6250.c"
#undef gpiod_set_value_cansleep
#undef module_platform_driver

struct pm_test_irq {
	atomic_t masked;
	atomic_t pending;
	struct irq_work work;
	int irq;
};

static void pm_irq_mask(struct irq_data *data)
{
	struct pm_test_irq *t = irq_data_get_irq_chip_data(data);

	atomic_set(&t->masked, 1);
}

static void pm_irq_unmask(struct irq_data *data)
{
	struct pm_test_irq *t = irq_data_get_irq_chip_data(data);

	atomic_set(&t->masked, 0);
	if (atomic_read(&t->pending))
		irq_work_queue(&t->work);
}

static void pm_irq_inject(struct irq_work *work)
{
	struct pm_test_irq *t = container_of(work, struct pm_test_irq, work);

	if (!atomic_read(&t->masked) && atomic_xchg(&t->pending, 0))
		generic_handle_irq_safe(t->irq);
}

static unsigned int pm_irq_startup(struct irq_data *data)
{
	pm_irq_unmask(data);
	return 0;
}

static void pm_irq_raise(struct pm_test_irq *t)
{
	atomic_set(&t->pending, 1);
	if (!atomic_read(&t->masked))
		irq_work_queue(&t->work);
}

static struct irq_chip pm_irq_chip = {
	.name = "sil6250-pm-test",
	.irq_mask = pm_irq_mask,
	.irq_disable = pm_irq_mask,
	.irq_unmask = pm_irq_unmask,
	.irq_startup = pm_irq_startup,
	.irq_shutdown = pm_irq_mask,
};

struct pm_close_worker {
	struct file file;
	struct completion *go;
	struct completion done;
	struct task_struct *task;
};

static int pm_close_fn(void *data)
{
	struct pm_close_worker *w = data;

	wait_for_completion_timeout(w->go, msecs_to_jiffies(2000));
	sil6250_release(NULL, &w->file);
	complete(&w->done);
	while (!kthread_should_stop())
		schedule_timeout_interruptible(msecs_to_jiffies(10));
	return 0;
}

struct pm_wait_worker {
	struct sil6250 *s;
	struct completion done;
	long rc;
	struct task_struct *task;
};

static int pm_wait_fn(void *data)
{
	struct pm_wait_worker *w = data;

	allow_signal(SIGTERM);
	w->rc = sil6250_wait_irq(w->s, 5000);
	complete(&w->done);
	flush_signals(current);
	while (!kthread_should_stop())
		schedule_timeout_interruptible(msecs_to_jiffies(10));
	return 0;
}

static void pm_gpio_log_reset(struct pm_gpio_log *log)
{
	atomic_set(&log->write_low, 0);
	atomic_set(&log->read_low, 0);
	atomic_set(&log->high_calls, 0);
}

static int pm_arm_irq(struct sil6250 *s, struct pm_test_irq *irq_state)
{
	if (atomic_xchg(&s->irq_masked, 0) == 1)
		enable_irq(s->irq);
	if (atomic_read(&s->irq_masked) != 0 || atomic_read(&irq_state->masked) != 0)
		return -EPROTO;
	return 0;
}

static int pm_test_suspend_resume(struct platform_device *pdev,
				  struct sil6250 *s,
				  struct pm_test_irq *irq_state,
				  struct pm_gpio_log *log)
{
	int ret;

	ret = pm_arm_irq(s, irq_state);
	if (ret)
		return ret;
	pm_gpio_log_reset(log);
	reinit_completion(&s->rx_irq);

	ret = sil6250_pm_suspend(&pdev->dev);
	if (ret)
		return ret;
	if (atomic_read(&s->irq_masked) != 1 || atomic_read(&irq_state->masked) != 1 ||
	    atomic_read(&log->write_low) != 1 || atomic_read(&log->read_low) != 1 ||
	    atomic_read(&log->high_calls) != 0)
		return -EPROTO;

	/* A level assertion while suspended must stay masked. */
	pm_irq_raise(irq_state);
	if (wait_for_completion_timeout(&s->rx_irq, msecs_to_jiffies(10)))
		return -EPROTO;

	pm_gpio_log_reset(log);
	ret = sil6250_pm_resume(&pdev->dev);
	if (ret)
		return ret;
	if (atomic_read(&s->irq_masked) != 1 || atomic_read(&irq_state->masked) != 1 ||
	    atomic_read(&log->write_low) != 1 || atomic_read(&log->read_low) != 1 ||
	    atomic_read(&log->high_calls) != 0)
		return -EPROTO;

	/* Clear pending bit so later tests start quiescent. */
	atomic_set(&irq_state->pending, 0);
	return 0;
}

static int pm_test_release_quiesce(struct sil6250 *s,
				   struct pm_test_irq *irq_state,
				   struct pm_gpio_log *log)
{
	struct file *files;
	int ret;

	files = kcalloc(2, sizeof(*files), GFP_KERNEL);
	if (!files)
		return -ENOMEM;
	files[0].private_data = &s->misc;
	files[1].private_data = &s->misc;

	ret = sil6250_open(NULL, &files[0]);
	if (ret) {
		kfree(files);
		return ret;
	}
	ret = sil6250_open(NULL, &files[1]);
	if (ret) {
		sil6250_release(NULL, &files[0]);
		kfree(files);
		return ret;
	}

	ret = pm_arm_irq(s, irq_state);
	if (ret) {
		sil6250_release(NULL, &files[1]);
		sil6250_release(NULL, &files[0]);
		kfree(files);
		return ret;
	}
	pm_gpio_log_reset(log);

	/* First close (2 -> 1) must NOT mask the active IRQ or touch GPIOs. */
	sil6250_release(NULL, &files[0]);
	if (atomic_read(&s->irq_masked) != 0 || atomic_read(&irq_state->masked) != 0 ||
	    atomic_read(&log->write_low) != 0 || atomic_read(&log->read_low) != 0) {
		sil6250_release(NULL, &files[1]);
		kfree(files);
		return -EPROTO;
	}

	/* Last close (1 -> 0) MUST mask the IRQ and drive both strobes low. */
	sil6250_release(NULL, &files[1]);
	kfree(files);
	if (atomic_read(&s->irq_masked) != 1 || atomic_read(&irq_state->masked) != 1 ||
	    atomic_read(&log->write_low) != 1 || atomic_read(&log->read_low) != 1 ||
	    atomic_read(&log->high_calls) != 0 || atomic_read(&s->users) != 0 ||
	    s->open_count != 0)
		return -EPROTO;

	return 0;
}

static int pm_test_concurrent_close(struct sil6250 *s,
				    struct pm_test_irq *irq_state,
				    struct pm_gpio_log *log)
{
	struct pm_close_worker *workers;
	struct completion go;
	int i, ret = 0;

	workers = kcalloc(4, sizeof(*workers), GFP_KERNEL);
	if (!workers)
		return -ENOMEM;
	init_completion(&go);

	for (i = 0; i < 4; i++) {
		workers[i].file.private_data = &s->misc;
		workers[i].go = &go;
		init_completion(&workers[i].done);
		ret = sil6250_open(NULL, &workers[i].file);
		if (ret)
			goto err_open;
	}

	ret = pm_arm_irq(s, irq_state);
	if (ret)
		goto err_open;
	pm_gpio_log_reset(log);

	for (i = 0; i < 4; i++) {
		workers[i].task = kthread_run(pm_close_fn, &workers[i],
					      "sil6250-pm-close");
		if (IS_ERR(workers[i].task)) {
			ret = PTR_ERR(workers[i].task);
			workers[i].task = NULL;
			break;
		}
	}
	complete_all(&go);

	for (i = 0; i < 4; i++) {
		if (!workers[i].task)
			continue;
		if (!wait_for_completion_timeout(&workers[i].done,
						 msecs_to_jiffies(2000)))
			ret = -ETIMEDOUT;
		kthread_stop(workers[i].task);
	}
	kfree(workers);
	if (ret)
		return ret;

	if (atomic_read(&s->irq_masked) != 1 || atomic_read(&irq_state->masked) != 1 ||
	    atomic_read(&log->write_low) != 1 || atomic_read(&log->read_low) != 1 ||
	    atomic_read(&s->users) != 0 || s->open_count != 0)
		return -EPROTO;
	return 0;

err_open:
	while (--i >= 0)
		sil6250_release(NULL, &workers[i].file);
	kfree(workers);
	return ret;
}

static int pm_test_interruptible_wait(struct sil6250 *s,
				      struct pm_test_irq *irq_state)
{
	struct pm_wait_worker w;
	unsigned long deadline;
	int ret = 0;

	w.s = s;
	w.rc = 0;
	init_completion(&w.done);

	w.task = kthread_run(pm_wait_fn, &w, "sil6250-pm-wait");
	if (IS_ERR(w.task))
		return PTR_ERR(w.task);

	deadline = jiffies + msecs_to_jiffies(1000);
	while (atomic_read(&s->irq_masked) != 0 && time_before(jiffies, deadline))
		usleep_range(500, 1000);
	if (atomic_read(&s->irq_masked) != 0) {
		ret = -ETIMEDOUT;
		goto out;
	}
	usleep_range(1000, 2000);

	send_sig(SIGTERM, w.task, 1);
	if (!wait_for_completion_timeout(&w.done, msecs_to_jiffies(1000))) {
		ret = -ETIMEDOUT;
		goto out;
	}
	if (w.rc != -ERESTARTSYS || atomic_read(&s->irq_masked) != 1 ||
	    atomic_read(&irq_state->masked) != 1)
		ret = -EPROTO;

out:
	if (ret) {
		complete_all(&s->rx_irq);
		wait_for_completion_timeout(&w.done, msecs_to_jiffies(2000));
	}
	kthread_stop(w.task);
	return ret;
}

static int pm_test_irq_race_depth(struct platform_device *pdev,
				  struct sil6250 *s,
				  struct pm_test_irq *irq_state)
{
	int i, ret;

	/*
	 * Race IRQ firing against sil6250_pm_suspend(): if double disable_irq
	 * ever occurred, irq depth would become 2 and the subsequent wait_irq
	 * would time out instead of receiving the next raised interrupt.
	 */
	for (i = 0; i < 32; i++) {
		ret = pm_arm_irq(s, irq_state);
		if (ret)
			return ret;
		pm_irq_raise(irq_state);
		ret = sil6250_pm_suspend(&pdev->dev);
		if (ret)
			return ret;
		if (atomic_read(&s->irq_masked) != 1 ||
		    atomic_read(&irq_state->masked) != 1)
			return -EPROTO;
		atomic_set(&irq_state->pending, 0);
		/* Prove IRQ depth stayed balanced at 1: raise and wait_irq must succeed. */
		pm_irq_raise(irq_state);
		if (sil6250_wait_irq(s, 500) != 0)
			return -EPROTO;
		if (atomic_read(&s->irq_masked) != 1 ||
		    atomic_read(&irq_state->masked) != 1)
			return -EPROTO;
	}
	return 0;
}

static void pm_vma_set_flags(struct vm_area_struct *vma, vm_flags_t flags)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	vm_flags_init(vma, flags);
#else
	vma->vm_flags = flags;
#endif
}

static int pm_test_mmap_hardening(struct sil6250 *s)
{
	struct file *file;
	struct vm_area_struct *vma;
	int ret = 0;

	file = kzalloc(sizeof(*file), GFP_KERNEL);
	vma = kzalloc(sizeof(*vma), GFP_KERNEL);
	if (!file || !vma) {
		kfree(vma);
		kfree(file);
		return -ENOMEM;
	}
	file->private_data = s;

	/* Read-only fds must not map the MMIO mailbox window. */
	file->f_mode = FMODE_READ;
	vma->vm_start = 0;
	vma->vm_end = PAGE_SIZE;
	vma->vm_pgoff = 0;
	pm_vma_set_flags(vma, VM_SHARED | VM_READ);
	if (sil6250_mmap(file, vma) != -EPERM) {
		ret = -EPROTO;
		goto out;
	}

	/* Private (non-shared) MMIO mapping must be rejected with -EINVAL. */
	file->f_mode = FMODE_READ | FMODE_WRITE;
	vma->vm_start = 0;
	vma->vm_end = PAGE_SIZE;
	vma->vm_pgoff = 0;
	pm_vma_set_flags(vma, VM_READ | VM_WRITE);
	if (sil6250_mmap(file, vma) != -EINVAL) {
		ret = -EPROTO;
		goto out;
	}

	/* Executable MMIO mapping must be rejected with -EPERM. */
	pm_vma_set_flags(vma, VM_SHARED | VM_READ | VM_WRITE | VM_EXEC);
	if (sil6250_mmap(file, vma) != -EPERM) {
		ret = -EPROTO;
		goto out;
	}

	/* Non-zero page offset must be rejected with -EINVAL. */
	vma->vm_pgoff = 1;
	pm_vma_set_flags(vma, VM_SHARED | VM_READ | VM_WRITE);
	if (sil6250_mmap(file, vma) != -EINVAL) {
		ret = -EPROTO;
		goto out;
	}

	/* Oversized mapping must be rejected with -EINVAL. */
	vma->vm_pgoff = 0;
	vma->vm_end = PAGE_SIZE * 2;
	if (sil6250_mmap(file, vma) != -EINVAL) {
		ret = -EPROTO;
		goto out;
	}

	/* Valid mapping must clear VM_MAYEXEC and set VM_DONTCOPY|VM_DONTEXPAND|VM_DONTDUMP. */
	vma->vm_end = PAGE_SIZE;
	pm_vma_set_flags(vma, VM_SHARED | VM_READ | VM_WRITE | VM_MAYEXEC);
	{
		vm_flags_t out_flags = 0;
		const vm_flags_t req = VM_DONTCOPY | VM_DONTEXPAND | VM_DONTDUMP;

		if (sil6250_validate_mmap_vma(s, vma, &out_flags) != 0 ||
		    (out_flags & VM_MAYEXEC) ||
		    (out_flags & req) != req) {
			ret = -EPROTO;
			goto out;
		}
	}

	/* open_count saturation must return -EMFILE instead of wrapping. */
	{
		struct file tmp = { .private_data = &s->misc };

		s->open_count = UINT_MAX;
		if (sil6250_open(NULL, &tmp) != -EMFILE) {
			s->open_count = 0;
			ret = -EPROTO;
			goto out;
		}
		s->open_count = 0;
	}

	/* Read-only fds must not mutate GPIO lines or IRQ mask state. */
	file->f_mode = FMODE_READ;
	if (sil6250_ioctl(file, SIL6250_SET_GPIO, 0) != -EPERM ||
	    sil6250_ioctl(file, SIL6250_WAIT_IRQ, 0) != -EPERM ||
	    sil6250_ioctl(file, 0xdeadbeefU, 0) != -ENOTTY) {
		ret = -EPROTO;
		goto out;
	}

	/* Window alignment and upper-bound checks. */
	if (sil6250_valid_window(PAGE_SIZE + 1, PAGE_SIZE) ||
	    sil6250_valid_window(PAGE_SIZE, 0) ||
	    sil6250_valid_window(PAGE_SIZE, PAGE_SIZE / 2) ||
	    sil6250_valid_window(PAGE_SIZE, SIL6250_WINDOW_MAX + PAGE_SIZE) ||
	    !sil6250_valid_window(0xFE800000UL, PAGE_SIZE) ||
	    !sil6250_valid_window(0xFE800000UL, SIL6250_WINDOW_MAX)) {
		ret = -EPROTO;
		goto out;
	}

out:
	kfree(vma);
	kfree(file);
	return ret;
}

static int pm_test_tx_window_wipe(struct platform_device *pdev,
				  struct sil6250 *s,
				  struct pm_test_irq *irq_state)
{
	struct file *files;
	u8 *buf;
	size_t i;
	int ret = 0;

	buf = kzalloc(PAGE_SIZE, GFP_KERNEL);
	files = kcalloc(2, sizeof(*files), GFP_KERNEL);
	if (!buf || !files) {
		kfree(files);
		kfree(buf);
		return -ENOMEM;
	}
	memset(buf, 0xaa, PAGE_SIZE);
	s->window = (__force void __iomem *)buf;
	files[0].private_data = &s->misc;
	files[1].private_data = &s->misc;

	ret = sil6250_open(NULL, &files[0]);
	if (ret)
		goto out;
	ret = sil6250_open(NULL, &files[1]);
	if (ret) {
		sil6250_release(NULL, &files[0]);
		goto out;
	}

	/* First close (2 -> 1) must NOT wipe the active peer's TX buffer. */
	sil6250_release(NULL, &files[0]);
	if (buf[0] != 0xaa || buf[SIL6250_TX_CLEAR_LEN - 1] != 0xaa) {
		sil6250_release(NULL, &files[1]);
		ret = -EPROTO;
		goto out;
	}

	/* Last close (1 -> 0) MUST zero TX (+0x000..+0x200) and leave RX untouched. */
	sil6250_release(NULL, &files[1]);
	for (i = 0; i < SIL6250_TX_CLEAR_LEN; i++) {
		if (buf[i] != 0) {
			ret = -EPROTO;
			goto out;
		}
	}
	for (i = SIL6250_TX_CLEAR_LEN; i < PAGE_SIZE; i++) {
		if (buf[i] != 0xaa) {
			ret = -EPROTO;
			goto out;
		}
	}

	/* Suspend MUST also wipe TX (+0x000..+0x200) and leave RX untouched. */
	memset(buf, 0x55, PAGE_SIZE);
	ret = sil6250_pm_suspend(&pdev->dev);
	if (ret)
		goto out;
	atomic_set(&irq_state->pending, 0);
	for (i = 0; i < SIL6250_TX_CLEAR_LEN; i++) {
		if (buf[i] != 0) {
			ret = -EPROTO;
			goto out;
		}
	}
	for (i = SIL6250_TX_CLEAR_LEN; i < PAGE_SIZE; i++) {
		if (buf[i] != 0x55) {
			ret = -EPROTO;
			goto out;
		}
	}

	/* Direct TX window clear (as invoked on remove) wipes TX only. */
	memset(buf, 0x33, PAGE_SIZE);
	sil6250_clear_tx_window(s);
	for (i = 0; i < SIL6250_TX_CLEAR_LEN; i++) {
		if (buf[i] != 0) {
			ret = -EPROTO;
			goto out;
		}
	}
	for (i = SIL6250_TX_CLEAR_LEN; i < PAGE_SIZE; i++) {
		if (buf[i] != 0x33) {
			ret = -EPROTO;
			goto out;
		}
	}

out:
	s->window = NULL;
	kfree(files);
	kfree(buf);
	return ret;
}

static int __init pm_test_init(void)
{
	struct platform_device *pdev;
	struct sil6250 *s;
	struct pm_test_irq irq_state;
	struct pm_gpio_log log;
	bool irq_requested = false;
	int irq = -1, iter, ret = 0;

	(void)&sil6250_driver;
	pdev = platform_device_alloc("sil6250-pm-test", PLATFORM_DEVID_NONE);
	if (!pdev)
		return -ENOMEM;
	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s) {
		platform_device_put(pdev);
		return -ENOMEM;
	}
	s->dev = &pdev->dev;
	s->window_size = PAGE_SIZE;
	s->gpio_write_done = PM_FAKE_WRITE_DONE;
	s->gpio_read_done = PM_FAKE_READ_DONE;
	init_completion(&s->rx_irq);
	mutex_init(&s->irq_lock);
	mutex_init(&s->gpio_lock);
	atomic_set(&s->users, 0);
	init_waitqueue_head(&s->users_wait);
	mutex_init(&s->lifecycle_lock);
	atomic_set(&s->irq_masked, 1);
	platform_set_drvdata(pdev, s);

	atomic_set(&irq_state.masked, 1);
	atomic_set(&irq_state.pending, 0);
	init_irq_work(&irq_state.work, pm_irq_inject);
	irq = irq_alloc_desc(NUMA_NO_NODE);
	if (irq < 0) {
		ret = irq;
		goto out;
	}
	irq_state.irq = irq;
	s->irq = irq;
	irq_set_chip_data(irq, &irq_state);
	irq_set_chip_and_handler(irq, &pm_irq_chip, handle_level_irq);
	irq_clear_status_flags(irq, IRQ_NOREQUEST | IRQ_NOPROBE);
	irq_set_status_flags(irq, IRQ_LEVEL);

	ret = sil6250_request_masked_irq(&pdev->dev, irq,
					 sil6250_irq_thread, "sil6250-pm-test", s);
	if (ret)
		goto out;
	irq_requested = true;

	pm_gpio_log_reset(&log);
	WRITE_ONCE(active_gpio_log, &log);

	for (iter = 0; iter < 4; iter++) {
		ret = pm_test_suspend_resume(pdev, s, &irq_state, &log);
		if (ret) {
			pr_err("sil6250_pm_test: suspend_resume failed iter=%d: %d\n", iter, ret);
			goto out;
		}
		ret = pm_test_release_quiesce(s, &irq_state, &log);
		if (ret) {
			pr_err("sil6250_pm_test: release_quiesce failed iter=%d: %d\n", iter, ret);
			goto out;
		}
		ret = pm_test_concurrent_close(s, &irq_state, &log);
		if (ret) {
			pr_err("sil6250_pm_test: concurrent_close failed iter=%d: %d\n", iter, ret);
			goto out;
		}
		ret = pm_test_interruptible_wait(s, &irq_state);
		if (ret) {
			pr_err("sil6250_pm_test: interruptible_wait failed iter=%d: %d\n", iter, ret);
			goto out;
		}
	}
	ret = pm_test_irq_race_depth(pdev, s, &irq_state);
	if (ret) {
		pr_err("sil6250_pm_test: irq_race_depth failed: %d\n", ret);
		goto out;
	}
	ret = pm_test_mmap_hardening(s);
	if (ret) {
		pr_err("sil6250_pm_test: mmap_hardening failed: %d\n", ret);
		goto out;
	}
	ret = pm_test_tx_window_wipe(pdev, s, &irq_state);
	if (ret) {
		pr_err("sil6250_pm_test: tx_window_wipe failed: %d\n", ret);
		goto out;
	}

	pr_info("sil6250_pm_test: passed suspend, release, concurrent close, signal wait, irq depth, mmap, and tx wipe checks\n");

out:
	WRITE_ONCE(active_gpio_log, NULL);
	if (irq_requested)
		devm_free_irq(&pdev->dev, irq, s);
	if (irq >= 0) {
		irq_work_sync(&irq_state.work);
		irq_set_chip_and_handler(irq, NULL, NULL);
		irq_set_chip_data(irq, NULL);
		irq_free_desc(irq);
	}
	platform_device_put(pdev);
	kfree(s);
	if (ret)
		pr_err("sil6250_pm_test: failed: %d\n", ret);
	return ret;
}

static void __exit pm_test_exit(void)
{
}

module_init(pm_test_init);
module_exit(pm_test_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("SIL6250 PM suspend, last-close quiesce, and signal wait test");
