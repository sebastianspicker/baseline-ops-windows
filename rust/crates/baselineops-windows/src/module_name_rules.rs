//! Pure rules for reading the `ModuleNames` policy key.

use baselineops_capabilities::ModuleNamesSnapshot;

/// Enumeration bound, well above any real module list.
const MAX_ENUMERATED: u32 = 1024;

/// Read value names by enumeration index until there are none left.
pub(crate) fn collect_module_names<E>(
    mut name: impl FnMut(u32) -> Result<Option<String>, E>,
) -> Result<ModuleNamesSnapshot, E> {
    let mut read = ModuleNamesSnapshot::missing();
    for index in 0..MAX_ENUMERATED {
        match name(index)? {
            // The default value of the key has no name.
            Some(name) if name.is_empty() => {}
            Some(name) => read.names.push(name),
            None => return Ok(read),
        }
    }
    read.complete = false;
    Ok(read)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_value_name_is_a_module_name() {
        let names = ["", "*", "Microsoft.PowerShell.*", "1"];
        let read = collect_module_names(|index| {
            let name = names.get(usize::try_from(index).expect("index"));
            Ok::<_, ()>(name.map(|name| (*name).to_owned()))
        })
        .expect("readable key");
        assert_eq!(read.names, names[1..]);
        assert!(read.complete);
    }

    #[test]
    fn an_endless_key_stops_at_the_bound() {
        let read =
            collect_module_names(|_| Ok::<_, ()>(Some("*".to_owned()))).expect("readable key");
        assert!(!read.complete);
    }
}
