## step 1 : saving registers values

``` c++
                0x9C, // pushf (save flags)
		0x50, // push rax
		0x53, // push rbx
		0x51, // push rcx
		0x52, // push rdx
		0x56, // push rsi
		0x57, // push rdi
		0x41, 0x50, // push r8
		0x41, 0x51, // push r9
		0x41, 0x52, // push r10
		0x41, 0x53, // push r11
		0x41, 0x54, // push r12
		0x41, 0x55, // push r13
		0x41, 0x56, // push r14
		0x41, 0x57, // push r15
```

basically whenever we want to hijack a function thread aka(***interrupt***) a function from executing its ***OWN code*** we need to save all [general-registers](https://docs.microsoft.com/en-us/windows-hardware/drivers/debugger/x64-architecture) and [flags](https://en.wikipedia.org/wiki/FLAGS_register).

***why do we need do that?***

because some registers will contain information such as _arguments_ that should got passed to the ***Original-function*** and some flags may be needed by other functions/original-function to-do specific operations if a flag was set/not etc.. and we don't want to change original code behavior so we save them on the ***stack*** and restore them when we finish executing our code.

***also note*** 
* we do not need to save the rsp register AKA ***stack pointer*** reason(_since it will point to the same stack location once we return from our shellcode_)
* we do not need to save the rip register AKA ***instruction pointer that points to the next instruction to be executed***

## step 2 : the actual hooking

