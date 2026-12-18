//! Kernel notification, interrupt-route, and IPC error extensions beyond the SPEC model.

use crate::state::{InterruptRoute, KernelAuthority, MAX_INTERRUPTS};
use crate::types::{Handle, ModelError, ObjectKind, Rights, TaskId};

/// Errors from notification and interrupt-delivery extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcError {
    Model(ModelError),
    WaitersFull,
    NotificationOverflow,
    IrqOutOfRange,
    IrqUnrouted,
    IrqMasked,
    IrqAlreadyBound,
    IrqRevoked,
    IrqNotOwner,
    WrongObjectKind,
}

impl From<ModelError> for IpcError {
    fn from(value: ModelError) -> Self {
        Self::Model(value)
    }
}

impl IpcError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Model(err) => err.as_str(),
            Self::WaitersFull => "WaitersFull",
            Self::NotificationOverflow => "NotificationOverflow",
            Self::IrqOutOfRange => "IrqOutOfRange",
            Self::IrqUnrouted => "IrqUnrouted",
            Self::IrqMasked => "IrqMasked",
            Self::IrqAlreadyBound => "IrqAlreadyBound",
            Self::IrqRevoked => "IrqRevoked",
            Self::IrqNotOwner => "IrqNotOwner",
            Self::WrongObjectKind => "WrongObjectKind",
        }
    }
}

/// Result of signalling a notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationSignal {
    Counted { pending: u32 },
    Woke { task: TaskId },
}

/// Result of attempting to wait on a notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationWait {
    Signaled { remaining: u32 },
    Blocked,
}

/// Result of delivering one interrupt line to its bound notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterruptDelivery {
    pub woke: Option<TaskId>,
    pub pending: u32,
}

/// Observable state of an interrupt route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterruptStatus {
    pub bound: bool,
    pub enabled: bool,
    pub deliveries: u64,
    pub masked_count: u64,
}

pub(crate) fn cleanup_task_extensions(state: &mut KernelAuthority, task_id: TaskId) {
    let object_count = state.object_count;
    let mut object_index = 0;
    while object_index < object_count {
        if let Some(notification) = state.objects[object_index].notification.as_mut() {
            let _ = notification.remove_waiter(task_id);
        }
        object_index += 1;
    }
    let mut route_index = 0;
    while route_index < MAX_INTERRUPTS {
        if state.routes[route_index].active {
            let mut deactivate = state.routes[route_index].owner == task_id;
            let target = state.routes[route_index].target_object;
            if let Some(notification) = state.notification_owner_object(target)
                && notification == task_id
            {
                deactivate = true;
            }
            if deactivate {
                state.routes[route_index].active = false;
                state.routes[route_index].enabled = false;
            }
        }
        route_index += 1;
    }
}

impl KernelAuthority {
    fn notification_owner_object(&self, object_id: crate::types::ObjectId) -> Option<TaskId> {
        self.object(object_id)
            .ok()
            .and_then(|object| object.notification.as_ref())
            .map(|notification| notification.owner)
    }

    fn signal_object(
        &mut self,
        object_id: crate::types::ObjectId,
    ) -> Result<NotificationSignal, IpcError> {
        let notification = self
            .notification_mut(object_id)
            .ok_or(IpcError::WrongObjectKind)?;
        if let Some(task) = notification.pop_waiter() {
            return Ok(NotificationSignal::Woke { task });
        }
        if notification.pending == u32::MAX {
            return Err(IpcError::NotificationOverflow);
        }
        notification.pending += 1;
        Ok(NotificationSignal::Counted {
            pending: notification.pending,
        })
    }

    /// Signal a notification handle; wakes the oldest waiter or increments pending count.
    pub fn signal_notification(
        &mut self,
        task: TaskId,
        handle: Handle,
    ) -> Result<NotificationSignal, IpcError> {
        let grant_id = self.resolve_handle(task, handle)?;
        let grant = *self.grant(grant_id).ok_or(ModelError::TaskNotFound)?;
        if !grant.rights.contains(Rights::SIGNAL) {
            return Err(IpcError::Model(ModelError::MissingRights));
        }
        let object = self.object(grant.object)?;
        if object.kind != ObjectKind::Notification || object.notification.is_none() {
            return Err(IpcError::WrongObjectKind);
        }
        self.signal_object(object.id)
    }

    /// Wait on a notification handle; consumes a pending signal or registers a waiter.
    pub fn wait_notification(
        &mut self,
        task: TaskId,
        handle: Handle,
    ) -> Result<NotificationWait, IpcError> {
        let grant_id = self.resolve_handle(task, handle)?;
        let grant = *self.grant(grant_id).ok_or(ModelError::TaskNotFound)?;
        if !grant.rights.contains(Rights::READ) {
            return Err(IpcError::Model(ModelError::MissingRights));
        }
        let object = self.object(grant.object)?;
        if object.kind != ObjectKind::Notification {
            return Err(IpcError::WrongObjectKind);
        }
        let object_id = object.id;
        let notification = self
            .notification_mut(object_id)
            .ok_or(IpcError::WrongObjectKind)?;
        if notification.pending > 0 {
            notification.pending -= 1;
            return Ok(NotificationWait::Signaled {
                remaining: notification.pending,
            });
        }
        if notification.has_waiter(task) {
            return Ok(NotificationWait::Blocked);
        }
        if !notification.push_waiter(task) {
            return Err(IpcError::WaitersFull);
        }
        Ok(NotificationWait::Blocked)
    }

    /// Remove `task` from a notification's waiter queue.
    pub fn cancel_wait(&mut self, task: TaskId, handle: Handle) -> Result<bool, IpcError> {
        let grant_id = self.resolve_handle(task, handle)?;
        let grant = *self.grant(grant_id).ok_or(ModelError::TaskNotFound)?;
        let object = self.object(grant.object)?;
        if object.kind != ObjectKind::Notification || object.notification.is_none() {
            return Err(IpcError::WrongObjectKind);
        }
        let notification = self
            .notification_mut(grant.object)
            .ok_or(IpcError::WrongObjectKind)?;
        Ok(notification.remove_waiter(task))
    }

    fn resolve_interrupt_handle(
        &self,
        irq: u8,
        task: TaskId,
        handle: Handle,
    ) -> Result<(usize, crate::types::GrantId), IpcError> {
        let route_index = usize::from(irq);
        if route_index >= MAX_INTERRUPTS {
            return Err(IpcError::IrqOutOfRange);
        }
        let grant_id = self.resolve_handle(task, handle)?;
        let grant = *self.grant(grant_id).ok_or(ModelError::TaskNotFound)?;
        if !grant.rights.contains(Rights::MANAGE) {
            return Err(IpcError::Model(ModelError::MissingRights));
        }
        let object = self.object(grant.object)?;
        if object.kind != ObjectKind::Notification || object.notification.is_none() {
            return Err(IpcError::WrongObjectKind);
        }
        Ok((route_index, grant_id))
    }

    /// Bind an interrupt line to a Notification object requiring `MANAGE`.
    pub fn bind_interrupt(
        &mut self,
        irq: u8,
        task: TaskId,
        handle: Handle,
    ) -> Result<(), IpcError> {
        let (route_index, grant_id) = self.resolve_interrupt_handle(irq, task, handle)?;
        if self.routes[route_index].active {
            return Err(IpcError::IrqAlreadyBound);
        }
        let grant = *self.grant(grant_id).ok_or(ModelError::TaskNotFound)?;
        let owner = self
            .notification_owner_object(grant.object)
            .ok_or(IpcError::WrongObjectKind)?;
        if !self.task(owner)?.lifecycle.is_alive() {
            return Err(IpcError::Model(ModelError::ReceiverDead));
        }
        self.routes[route_index] = InterruptRoute {
            active: true,
            enabled: true,
            target_object: grant.object,
            target_grant: grant_id,
            owner: task,
            deliveries: 0,
            masked_count: 0,
        };
        Ok(())
    }

    /// Disable interrupt delivery for an active route.
    pub fn mask_interrupt(
        &mut self,
        irq: u8,
        task: TaskId,
        handle: Handle,
    ) -> Result<(), IpcError> {
        let (route_index, grant_id) = self.resolve_interrupt_handle(irq, task, handle)?;
        let grant = *self.grant(grant_id).ok_or(ModelError::TaskNotFound)?;
        if !self.routes[route_index].active {
            return Err(IpcError::IrqUnrouted);
        }
        if self.routes[route_index].owner != task
            || self.routes[route_index].target_object != grant.object
        {
            return Err(IpcError::IrqNotOwner);
        }
        self.routes[route_index].enabled = false;
        Ok(())
    }

    /// Re-enable interrupt delivery for a masked route.
    pub fn unmask_interrupt(
        &mut self,
        irq: u8,
        task: TaskId,
        handle: Handle,
    ) -> Result<(), IpcError> {
        let (route_index, grant_id) = self.resolve_interrupt_handle(irq, task, handle)?;
        let grant = *self.grant(grant_id).ok_or(ModelError::TaskNotFound)?;
        if !self.routes[route_index].active {
            return Err(IpcError::IrqUnrouted);
        }
        if self.routes[route_index].owner != task
            || self.routes[route_index].target_object != grant.object
        {
            return Err(IpcError::IrqNotOwner);
        }
        self.routes[route_index].enabled = true;
        Ok(())
    }

    /// Unbind an active interrupt route.
    pub fn unbind_interrupt(
        &mut self,
        irq: u8,
        task: TaskId,
        handle: Handle,
    ) -> Result<(), IpcError> {
        let (route_index, grant_id) = self.resolve_interrupt_handle(irq, task, handle)?;
        let grant = *self.grant(grant_id).ok_or(ModelError::TaskNotFound)?;
        if !self.routes[route_index].active {
            return Err(IpcError::IrqUnrouted);
        }
        if self.routes[route_index].owner != task
            || self.routes[route_index].target_object != grant.object
        {
            return Err(IpcError::IrqNotOwner);
        }
        self.routes[route_index].active = false;
        self.routes[route_index].enabled = false;
        Ok(())
    }

    /// Deliver one hardware interrupt line to its bound notification or refuse it.
    pub fn deliver_interrupt(&mut self, irq: u8) -> Result<InterruptDelivery, IpcError> {
        let route_index = usize::from(irq);
        if route_index >= MAX_INTERRUPTS {
            return Err(IpcError::IrqOutOfRange);
        }
        if !self.routes[route_index].active {
            return Err(IpcError::IrqUnrouted);
        }
        if !self.routes[route_index].enabled {
            self.routes[route_index].masked_count += 1;
            return Err(IpcError::IrqMasked);
        }
        let target_object = self.routes[route_index].target_object;
        let target_grant = self.routes[route_index].target_grant;
        if self.is_grant_revoked(target_grant) {
            self.routes[route_index].active = false;
            self.routes[route_index].enabled = false;
            return Err(IpcError::IrqRevoked);
        }
        if let Some(owner) = self.notification_owner_object(target_object) {
            if !self.task(owner)?.lifecycle.is_alive() {
                self.routes[route_index].active = false;
                self.routes[route_index].enabled = false;
                return Err(IpcError::IrqRevoked);
            }
        } else {
            self.routes[route_index].active = false;
            self.routes[route_index].enabled = false;
            return Err(IpcError::WrongObjectKind);
        }
        let signal = self.signal_object(target_object)?;
        self.routes[route_index].deliveries += 1;
        Ok(match signal {
            NotificationSignal::Woke { task } => InterruptDelivery {
                woke: Some(task),
                pending: 0,
            },
            NotificationSignal::Counted { pending } => InterruptDelivery {
                woke: None,
                pending,
            },
        })
    }

    /// Observe route counters for verification and diagnostics.
    pub fn interrupt_status(&self, irq: u8) -> Result<InterruptStatus, IpcError> {
        let route_index = usize::from(irq);
        if route_index >= MAX_INTERRUPTS {
            return Err(IpcError::IrqOutOfRange);
        }
        let route = self.routes[route_index];
        Ok(InterruptStatus {
            bound: route.active,
            enabled: route.enabled,
            deliveries: route.deliveries,
            masked_count: route.masked_count,
        })
    }
}
