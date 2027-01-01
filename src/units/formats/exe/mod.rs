//! Units of `formats.exe`, `formats.macho` and `formats.java`.

pub mod dsjava;
pub mod javalib;
pub mod jvdasm;
pub mod jvstr;
pub mod machometa;
pub mod opc;
pub mod vaddr;
#[cfg(feature = "formats-exe")]
pub mod vcall;
#[cfg(feature = "formats-exe")]
pub mod vmemref;
pub mod vsect;
pub mod vsnip;
#[cfg(feature = "formats-exe")]
pub mod vstack;

#[cfg(test)]
mod tests;

crate::units::unit_entries! {
    "dsjava" => dsjava::DsJava,
    "jvdasm" => jvdasm::JvDasm,
    "jvstr" => jvstr::JvStr,
    "machometa" => machometa::MachOMeta,
    "opc" => opc::Opc,
    "vaddr" => vaddr::VAddr,
    "vcall" => vcall::VCall,
    "vmemref" => vmemref::VMemRef,
    "vsect" => vsect::VSect,
    "vsnip" => vsnip::VSnip,
    "vstack" => vstack::VStack,
}
