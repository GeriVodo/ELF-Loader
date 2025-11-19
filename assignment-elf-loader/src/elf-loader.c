// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <elf.h>
#include <string.h>
#include <time.h>
#include <stdint.h>

void *map_elf(const char *filename)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		perror("mmap");
		close(fd);
		exit(1);
	}

	return file;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
	// Contents of the ELF file are in the buffer: elf_contents[x] is the x-th byte of the ELF file.
	void *elf_contents = map_elf(filename);

	/**
	 * TODO: ELF Header Validation
	 * Validate ELF magic bytes - "Not a valid ELF file" + exit code 3 if invalid.
	 * Validate ELF class is 64-bit (ELFCLASS64) - "Not a 64-bit ELF" + exit code 4 if invalid.
	 */

	Elf64_Ehdr *header = (Elf64_Ehdr *)elf_contents;

	if (header->e_ident[0] != ELFMAG0 || header->e_ident[1] != ELFMAG1 ||
		header->e_ident[2] != ELFMAG2 || header->e_ident[3] != ELFMAG3) {
		fprintf(stderr, "Not a valid ELF file\n");
		exit(3);
	}

	if (header->e_ident[EI_CLASS] != ELFCLASS64) {
		fprintf(stderr, "Not a 64-bit ELF\n");
		exit(4);
	}

	/**
	 * TODO: Load PT_LOAD segments
	 * For minimal syscall-only binaries.
	 * For each PT_LOAD segment:
	 * - Map the segments in memory. Permissions can be RWX for now.
	 */

	Elf64_Phdr *program_headers = (Elf64_Phdr *)((char *)elf_contents + header->e_phoff);
	long page_size = 4096;

	uintptr_t load_base = 0;

	if (header->e_type == ET_DYN) {
		uintptr_t min_vaddr = -1;
		uintptr_t max_vaddr = 0;

		for (int i = 0; i < header->e_phnum; i++) {
			if (program_headers[i].p_type == PT_LOAD) {
				if (program_headers[i].p_vaddr < min_vaddr)
					min_vaddr = program_headers[i].p_vaddr;

				uintptr_t end_vaddr = program_headers[i].p_vaddr + program_headers[i].p_memsz;

				if (end_vaddr > max_vaddr)
					max_vaddr = end_vaddr;
			}
		}

		uintptr_t total_size = max_vaddr - min_vaddr;
		void *base_ptr = mmap(NULL, total_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

		load_base = (uintptr_t)base_ptr - min_vaddr;
	}

	int fd = open(filename, O_RDONLY);

	for (int i = 0; i < header->e_phnum; i++) {
		if (program_headers[i].p_type != PT_LOAD)
			continue;

		unsigned long segment_address = program_headers[i].p_vaddr;
		unsigned long page_start = segment_address - (segment_address % page_size);
		unsigned long offset_in_page = segment_address - page_start;

		unsigned long memory_size = program_headers[i].p_memsz + offset_in_page;
		unsigned long pages_needed = (memory_size + page_size - 1) / page_size;
		unsigned long total_map_size = pages_needed * page_size;

		void *mapped = mmap((void *)(load_base + page_start), total_map_size,
							PROT_READ | PROT_WRITE | PROT_EXEC,
							MAP_PRIVATE | MAP_FIXED,
							fd, program_headers[i].p_offset - offset_in_page);

		if (program_headers[i].p_memsz > program_headers[i].p_filesz) {
			void *bss_start = (void *)(load_base + segment_address + program_headers[i].p_filesz);
			unsigned long bss_size = program_headers[i].p_memsz - program_headers[i].p_filesz;

			memset(bss_start, 0, bss_size);
		}
	}
	close(fd);

	/**
	 * TODO: Load Memory Regions with Correct Permissions
	 * For each PT_LOAD segment:
	 *	- Set memory permissions according to program header p_flags (PF_R, PF_W, PF_X).
	 *	- Use mprotect() or map with the correct permissions directly using mmap().
	 */

	for (int i = 0; i < header->e_phnum; i++) {
		if (program_headers[i].p_type != PT_LOAD)
			continue;

		unsigned long segment_address = program_headers[i].p_vaddr;
		unsigned long page_start = segment_address - (segment_address % page_size);
		unsigned long offset_in_page = segment_address - page_start;
		unsigned long memory_size = program_headers[i].p_memsz + offset_in_page;
		unsigned long pages_needed = (memory_size + page_size - 1) / page_size;
		unsigned long total_map_size = pages_needed * page_size;

		int permissions = 0;
		
		if (program_headers[i].p_flags & PF_R)
			permissions |= PROT_READ;
		if (program_headers[i].p_flags & PF_W)
			permissions |= PROT_WRITE;
		if (program_headers[i].p_flags & PF_X)
			permissions |= PROT_EXEC;

		mprotect((void *)(load_base + page_start), total_map_size, permissions);
	}

	/**
	 * TODO: Support Static Non-PIE Binaries with libc
	 * Must set up a valid process stack, including:
	 *	- argc, argv, envp
	 *	- auxv vector (with entries like AT_PHDR, AT_PHENT, AT_PHNUM, etc.)
	 * Note: Beware of the AT_RANDOM, AT_PHDR entries, the application will crash if you do not set them up properly.
	 */

	int stack_size = (8 * 1024 * 1024);

	void *stack_base = mmap(NULL, stack_size, PROT_READ | PROT_WRITE,
							MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);

	void *sp = (char *)stack_base + stack_size;

	size_t total_strings_size = 0;
	int env_count = 0;

	for (int i = 0; i < argc; i++)
		total_strings_size += strlen(argv[i]) + 1;
	if (envp) {
		for (env_count = 0; envp[env_count] != NULL; env_count++)
			total_strings_size += strlen(envp[env_count]) + 1;
	}

	char *string_area_top = (char *)sp - total_strings_size;
	char *string_ptr = string_area_top;

	char **arg_strings = malloc((argc + 1) * sizeof(char *));

	for (int i = 0; i < argc; i++) {
		arg_strings[i] = string_ptr;
		memcpy(string_ptr, argv[i], strlen(argv[i]) + 1);
		string_ptr += strlen(argv[i]) + 1;
	}
	arg_strings[argc] = NULL;

	char **env_strings = malloc((env_count + 1) * sizeof(char *));

	for (int i = 0; i < env_count; i++) {
		env_strings[i] = string_ptr;
		memcpy(string_ptr, envp[i], strlen(envp[i]) + 1);
		string_ptr += strlen(envp[i]) + 1;
	}
	env_strings[env_count] = NULL;

	sp = string_area_top;

	unsigned char random_bytes[16];
	int random_file = open("/dev/urandom", O_RDONLY);

	read(random_file, random_bytes, 16);
	close(random_file);

	sp = (char *)sp - sizeof(random_bytes);
	memcpy(sp, random_bytes, sizeof(random_bytes));
	void *random_location = sp;

	Elf64_Addr phdr_location = 0;

	for (int i = 0; i < header->e_phnum; i++) {
		if (program_headers[i].p_offset <= header->e_phoff &&
		(program_headers[i].p_offset + program_headers[i].p_filesz) > header->e_phoff) {
			phdr_location = program_headers[i].p_vaddr + (header->e_phoff - program_headers[i].p_offset);
			break;
		}
	}

	Elf64_auxv_t auxv[16];
	int auxv_index = 0;

	auxv[auxv_index].a_type = AT_PHDR;
	auxv[auxv_index].a_un.a_val = phdr_location + load_base;
	auxv_index++;

	auxv[auxv_index].a_type = AT_PHENT;
	auxv[auxv_index].a_un.a_val = header->e_phentsize;
	auxv_index++;

	auxv[auxv_index].a_type = AT_PHNUM;
	auxv[auxv_index].a_un.a_val = header->e_phnum;
	auxv_index++;

	auxv[auxv_index].a_type = AT_ENTRY;
	auxv[auxv_index].a_un.a_val = header->e_entry + load_base;
	auxv_index++;

	auxv[auxv_index].a_type = AT_PAGESZ;
	auxv[auxv_index].a_un.a_val = page_size;
	auxv_index++;

	auxv[auxv_index].a_type = AT_RANDOM;
	auxv[auxv_index].a_un.a_val = (unsigned long)random_location;
	auxv_index++;

	auxv[auxv_index].a_type = AT_UID;
	auxv[auxv_index].a_un.a_val = getuid();
	auxv_index++;

	auxv[auxv_index].a_type = AT_EUID;
	auxv[auxv_index].a_un.a_val = geteuid();
	auxv_index++;

	auxv[auxv_index].a_type = AT_GID;
	auxv[auxv_index].a_un.a_val = getgid();
	auxv_index++;

	auxv[auxv_index].a_type = AT_EGID;
	auxv[auxv_index].a_un.a_val = getegid();
	auxv_index++;

	auxv[auxv_index].a_type = AT_SECURE;
	auxv[auxv_index].a_un.a_val = 0;
	auxv_index++;

	auxv[auxv_index].a_type = AT_NULL;
	auxv[auxv_index].a_un.a_val = 0;
	auxv_index++;

	size_t info_block_size = 0;

	info_block_size += sizeof(long);
	info_block_size += (argc + 1) * sizeof(char *);
	info_block_size += (env_count + 1) * sizeof(char *);
	info_block_size += auxv_index * sizeof(Elf64_auxv_t);

	sp = (char *)sp - info_block_size;
	sp = (void *)((uintptr_t)sp & ~0xF);

	void *current_sp = sp;

	*(long *)current_sp = argc;
	current_sp = (char *)current_sp + sizeof(long);

	memcpy(current_sp, arg_strings, (argc + 1) * sizeof(char *));
	current_sp = (char *)current_sp + (argc + 1) * sizeof(char *);

	memcpy(current_sp, env_strings, (env_count + 1) * sizeof(char *));
	current_sp = (char *)current_sp + (env_count + 1) * sizeof(char *);

	memcpy(current_sp, auxv, auxv_index * sizeof(Elf64_auxv_t));

	free(arg_strings);
	free(env_strings);

	/**
	 * TODO: Support Static PIE Executables
	 * Map PT_LOAD segments at a random load base.
	 * Adjust virtual addresses of segments and entry point by load_base.
	 * Stack setup (argc, argv, envp, auxv) same as above.
	 */

	// TODO: Set the entry point and the stack pointer
	void (*entry)() = (void (*)())(header->e_entry + load_base);

	// Transfer control
	__asm__ __volatile__(
			"mov %0, %%rsp\n"
			"xor %%rbp, %%rbp\n"
			"jmp *%1\n"
			:
			: "r"(sp), "r"(entry)
			: "memory"
			);
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
