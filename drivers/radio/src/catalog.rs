/// Bounded Wi-Fi network identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WifiNetworkId(u8);

impl WifiNetworkId {
    /// Wrap a raw fixture identifier.
    pub const fn new(raw: u8) -> Self {
        Self(raw)
    }

    /// Raw fixture identifier used for credential scoping.
    pub const fn raw(self) -> u8 {
        self.0
    }
}

/// Bounded Bluetooth device identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BluetoothDeviceId(u8);

impl BluetoothDeviceId {
    /// Wrap a raw fixture identifier.
    pub const fn new(raw: u8) -> Self {
        Self(raw)
    }

    /// Raw fixture identifier used for credential scoping.
    pub const fn raw(self) -> u8 {
        self.0
    }
}

/// Security mode exposed by the Wi-Fi fixture catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiSecurity {
    Wpa2Psk,
}

impl WifiSecurity {
    /// Stable lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wpa2Psk => "wpa2_psk",
        }
    }
}

/// Public metadata for one fixture access point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WifiNetworkInfo {
    pub id: WifiNetworkId,
    pub ssid: &'static str,
    pub security: WifiSecurity,
    pub signal_dbm: i16,
}

/// Public metadata for one fixture Bluetooth peripheral.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BluetoothDeviceInfo {
    pub id: BluetoothDeviceId,
    pub name: &'static str,
    pub class: &'static str,
    pub address: [u8; 6],
}

/// Simulated authorized test network.
pub const WIFI_AUXLAB_5G: WifiNetworkId = WifiNetworkId(1);
/// Simulated guest network.
pub const WIFI_AUXLAB_GUEST: WifiNetworkId = WifiNetworkId(2);
/// Simulated IoT network.
pub const WIFI_AUXLAB_IOT: WifiNetworkId = WifiNetworkId(3);

/// Simulated Bluetooth headset.
pub const BLUETOOTH_AUX_HEADSET: BluetoothDeviceId = BluetoothDeviceId(1);
/// Simulated Bluetooth keyboard.
pub const BLUETOOTH_AUX_KEYBOARD: BluetoothDeviceId = BluetoothDeviceId(2);
/// Simulated Bluetooth speaker.
pub const BLUETOOTH_AUX_SPEAKER: BluetoothDeviceId = BluetoothDeviceId(3);

/// Fixed Wi-Fi fixture catalog returned by discovery scans.
pub const WIFI_NETWORKS: &[WifiNetworkInfo] = &[
    WifiNetworkInfo {
        id: WIFI_AUXLAB_5G,
        ssid: "AuxLab-5G",
        security: WifiSecurity::Wpa2Psk,
        signal_dbm: -41,
    },
    WifiNetworkInfo {
        id: WIFI_AUXLAB_GUEST,
        ssid: "AuxLab-Guest",
        security: WifiSecurity::Wpa2Psk,
        signal_dbm: -55,
    },
    WifiNetworkInfo {
        id: WIFI_AUXLAB_IOT,
        ssid: "AuxLab-IoT",
        security: WifiSecurity::Wpa2Psk,
        signal_dbm: -68,
    },
];

/// Fixed Bluetooth fixture catalog returned by discovery scans.
pub const BLUETOOTH_DEVICES: &[BluetoothDeviceInfo] = &[
    BluetoothDeviceInfo {
        id: BLUETOOTH_AUX_HEADSET,
        name: "Aux Headset",
        class: "audio_headset",
        address: [0x02, 0x00, 0x00, 0x00, 0x00, 0x11],
    },
    BluetoothDeviceInfo {
        id: BLUETOOTH_AUX_KEYBOARD,
        name: "Aux Keyboard",
        class: "hid_keyboard",
        address: [0x02, 0x00, 0x00, 0x00, 0x00, 0x12],
    },
    BluetoothDeviceInfo {
        id: BLUETOOTH_AUX_SPEAKER,
        name: "Aux Speaker",
        class: "audio_speaker",
        address: [0x02, 0x00, 0x00, 0x00, 0x00, 0x13],
    },
];

pub(crate) fn wifi_network(id: WifiNetworkId) -> Option<&'static WifiNetworkInfo> {
    WIFI_NETWORKS.iter().find(|network| network.id == id)
}

pub(crate) fn bluetooth_device(id: BluetoothDeviceId) -> Option<&'static BluetoothDeviceInfo> {
    BLUETOOTH_DEVICES.iter().find(|device| device.id == id)
}
