# SPDX-License-Identifier: GPL-3.0-or-later
set(content "")
foreach(name IN LISTS packages)
	file(SHA256 "${root}/${name}/plugin.json" manifest)
	file(SHA256 "${root}/${name}/${name}.so" image)
	string(APPEND content "{ \"${name}\", \"${manifest}\", \"${image}\" },\n")
endforeach()
file(WRITE "${output}" "${content}")
