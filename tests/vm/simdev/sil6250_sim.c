// SPDX-License-Identifier: GPL-2.0
/*
 * Simulated SIL6250 mailbox for test VMs: runs the unmodified kernel/sil6250.c
 * on a fake platform device. The strobe GPIOs, the level-high RX doorbell and
 * the EC side of the window are handed to a sensor model in userspace through
 * /dev/sil6250-sim:
 *
 *   read()   one struct sim_event per rising strobe edge
 *   write()  stage a response at +0x200 and assert the doorbell
 *
 * A read-done strobe deasserts the doorbell. The window lives in memory that
 * must be reserved on the kernel command line (memmap=4K$<phys>).
 */
#include <linux/acpi.h>
#include <linux/delay.h>
#include <linux/gpio/consumer.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/irq.h>
#include <linux/irq_work.h>
#include <linux/irqdesc.h>
#include <linux/kfifo.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/platform_device.h>
#include <linux/poll.h>

static struct gpio_desc *sim_gpiod_get(struct device *dev, const char *con_id,
				       enum gpiod_flags flags);
static void sim_gpiod_set(struct gpio_desc *desc, int value);
static int sim_gpiod_to_irq(const struct gpio_desc *desc);

#undef module_platform_driver
#define module_platform_driver(driver)
#define devm_gpiod_get sim_gpiod_get
#define gpiod_set_value_cansleep sim_gpiod_set
#define gpiod_to_irq sim_gpiod_to_irq
#include "sil6250.c"

#define SIM_TX_LEN 0x200
#define SIM_RX_OFF 0x200
#define SIM_WINDOW 0x1000

enum { SIM_WRITE_DONE = 1, SIM_READ_DONE = 2 };

struct sim_event {
	__u32 type;
	__u32 was_staged;
	__u8 tx[SIM_TX_LEN];
};

static unsigned long window_phys;
module_param(window_phys, ulong, 0444);

static u8 sim_write_done, sim_read_done, sim_doorbell;
static DEFINE_KFIFO(sim_events, struct sim_event, 64);
static DEFINE_SPINLOCK(sim_lock);
static DECLARE_WAIT_QUEUE_HEAD(sim_wait);
static struct platform_device *sim_pdev;
static void __iomem *sim_window;
static struct irq_work sim_irq_work;
static bool sim_level, sim_masked = true;
static bool sim_write_level, sim_read_level;
static int sim_irq;

static struct gpio_desc *sim_gpiod_get(struct device *dev, const char *con_id,
				       enum gpiod_flags flags)
{
	if (!strcmp(con_id, "write-done"))
		return (struct gpio_desc *)&sim_write_done;
	if (!strcmp(con_id, "read-done"))
		return (struct gpio_desc *)&sim_read_done;
	return (struct gpio_desc *)&sim_doorbell;
}

static int sim_gpiod_to_irq(const struct gpio_desc *desc)
{
	return sim_irq;
}

static void sim_gpiod_set(struct gpio_desc *desc, int value)
{
	static struct sim_event event;
	bool write_line = desc == (struct gpio_desc *)&sim_write_done;
	bool *level = write_line ? &sim_write_level : &sim_read_level;
	bool rising = value && !*level;
	unsigned long flags;

	*level = value;
	if (!rising)
		return;
	spin_lock_irqsave(&sim_lock, flags);
	event.type = write_line ? SIM_WRITE_DONE : SIM_READ_DONE;
	event.was_staged = sim_level;
	if (write_line)
		memcpy_fromio(event.tx, sim_window, SIM_TX_LEN);
	else
		WRITE_ONCE(sim_level, false);
	if (!kfifo_put(&sim_events, event))
		pr_warn_ratelimited("sil6250-sim: event lost\n");
	spin_unlock_irqrestore(&sim_lock, flags);
	wake_up(&sim_wait);
}

static void sim_irq_mask(struct irq_data *data)
{
	WRITE_ONCE(sim_masked, true);
}

static void sim_irq_unmask(struct irq_data *data)
{
	WRITE_ONCE(sim_masked, false);
	if (READ_ONCE(sim_level))
		irq_work_queue(&sim_irq_work);
}

static void sim_irq_fire(struct irq_work *work)
{
	if (READ_ONCE(sim_level) && !READ_ONCE(sim_masked))
		generic_handle_irq_safe(sim_irq);
}

static int sim_irq_set_type(struct irq_data *data, unsigned int type)
{
	return 0;
}

static struct irq_chip sim_irq_chip = {
	.name = "sil6250-sim",
	.irq_mask = sim_irq_mask,
	.irq_unmask = sim_irq_unmask,
	.irq_set_type = sim_irq_set_type,
};

static ssize_t sim_read(struct file *file, char __user *buf, size_t len, loff_t *pos)
{
	static struct sim_event event;
	unsigned long flags;
	int got;

	if (len < sizeof(event))
		return -EINVAL;
	spin_lock_irqsave(&sim_lock, flags);
	got = kfifo_get(&sim_events, &event);
	spin_unlock_irqrestore(&sim_lock, flags);
	if (!got)
		return -EAGAIN;
	return copy_to_user(buf, &event, sizeof(event)) ? -EFAULT : sizeof(event);
}

static ssize_t sim_write(struct file *file, const char __user *buf, size_t len, loff_t *pos)
{
	static u8 response[SIM_WINDOW - SIM_RX_OFF];

	if (!len || len > SIM_WINDOW - SIM_RX_OFF)
		return -EINVAL;
	if (READ_ONCE(sim_level))
		return -EBUSY;
	if (copy_from_user(response, buf, len))
		return -EFAULT;
	memset(response + len, 0, sizeof(response) - len);
	memcpy_toio(sim_window + SIM_RX_OFF, response, sizeof(response));
	wmb();
	WRITE_ONCE(sim_level, true);
	if (!READ_ONCE(sim_masked))
		irq_work_queue(&sim_irq_work);
	return len;
}

static __poll_t sim_poll(struct file *file, poll_table *wait)
{
	poll_wait(file, &sim_wait, wait);
	return kfifo_is_empty(&sim_events) ? 0 : EPOLLIN | EPOLLRDNORM;
}

static const struct file_operations sim_fops = {
	.owner = THIS_MODULE,
	.read = sim_read,
	.write = sim_write,
	.poll = sim_poll,
};

static const struct platform_device_id sim_ids[] = {
	{ "SIL6250:00" },
	{ }
};

static struct miscdevice sim_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "sil6250-sim",
	.fops = &sim_fops,
	.mode = 0600,
};

static int __init sim_init(void)
{
	struct resource res = DEFINE_RES_MEM(window_phys, SIM_WINDOW);
	int ret;

	if (!window_phys || page_is_ram(PHYS_PFN(window_phys)))
		return -EINVAL;
	sim_window = ioremap(window_phys, SIM_WINDOW);
	if (!sim_window)
		return -ENOMEM;
	memset_io(sim_window, 0, SIM_WINDOW);
	init_irq_work(&sim_irq_work, sim_irq_fire);
	/* No owner: request_irq() would otherwise pin this module. */
	sim_irq = __irq_alloc_descs(-1, 0, 1, NUMA_NO_NODE, NULL, NULL);
	if (sim_irq < 0) {
		ret = sim_irq;
		goto unmap;
	}
	irq_set_chip_and_handler(sim_irq, &sim_irq_chip, handle_level_irq);
	irq_modify_status(sim_irq, IRQ_NOREQUEST, 0);

	ret = misc_register(&sim_misc);
	if (ret)
		goto free_irq;
	sil6250_driver.id_table = sim_ids;
	ret = platform_driver_register(&sil6250_driver);
	if (ret)
		goto misc;
	sim_pdev = platform_device_alloc("SIL6250:00", PLATFORM_DEVID_NONE);
	if (!sim_pdev) {
		ret = -ENOMEM;
		goto driver;
	}
	ret = platform_device_add_resources(sim_pdev, &res, 1);
	if (!ret)
		ret = platform_device_add(sim_pdev);
	if (ret) {
		platform_device_put(sim_pdev);
		goto driver;
	}
	return 0;
driver:
	platform_driver_unregister(&sil6250_driver);
misc:
	misc_deregister(&sim_misc);
free_irq:
	irq_free_desc(sim_irq);
unmap:
	iounmap(sim_window);
	return ret;
}

static void __exit sim_exit(void)
{
	platform_device_unregister(sim_pdev);
	platform_driver_unregister(&sil6250_driver);
	misc_deregister(&sim_misc);
	irq_work_sync(&sim_irq_work);
	irq_free_desc(sim_irq);
	iounmap(sim_window);
}

module_init(sim_init);
module_exit(sim_exit);
