#!/usr/bin/env python3
#
# Cross Platform and Multi Architecture Advanced Binary Emulation Framework
#

"""API hooks on the exports of the DLLs of Wine, which run natively in Wine mode.

In the default mode an API is a Python function that stands for the real one, and `ql.os.set_api(name, handler, intercept)`
chooses between replacing it and watching it. With Wine's DLLs the API is real code, so the hooks go on the address of the
export, found by name in every DLL that is mapped:

  CALL  the handler runs instead of the function, with the arguments `(ql, address, name)` of the shim hooks; one that is
        decorated with `winsdkapi` reads its parameters and returns to the caller by itself. The emulator has handlers of its own
        for functions that need what is not there (the service control manager: see scm.py); the user's replace them
  ENTER the handler runs when the function is entered, and the function goes on; `params` is empty, as nothing says how many
        arguments the function takes: read them from the registers (for a function that is replaced, by the user or by the
        emulator, the hooks that `winsdkapi` runs get the parameters of its prototype)
  EXIT  the handler runs when the function returns, with its return value (rax); a value it returns replaces it

Hooks are set up as a DLL is mapped, so `set_api` has to come before the run.
"""

from typing import Callable, Mapping

from qiling import Qiling
from qiling.const import QL_INTERCEPT


class WineApiHooks:
    def __init__(self, ql: Qiling, emulations: Mapping[str, Callable] = {}) -> None:
        self.ql = ql
        self.emulations = emulations

        # an image that is mapped again, at the same address, after it was unmapped, has its hooks from before
        self.installed: set = set()

    def on_image(self, exports: Mapping[str, int]) -> None:
        """Hook the exports of a DLL that was mapped, that the user asked for by name, and those that the emulator answers itself"""

        apis = self.ql.os.user_defined_api

        for name, address in exports.items():
            if name in apis[QL_INTERCEPT.CALL]:
                self.__install('call', address, self.__call(name))

            # a function that the emulator answers, like one that the user replaces, is called through `winsdkapi`, which runs the
            # ENTER and EXIT hooks around it with the parameters it decoded: only the code that is run is watched here
            elif name in self.emulations:
                self.__install('emulate', address, self.__emulate(name))

            else:
                if name in apis[QL_INTERCEPT.ENTER]:
                    self.__install('enter', address, self.__enter(name))

                if name in apis[QL_INTERCEPT.EXIT]:
                    self.__install('exit', address, self.__exit(name))

    def __install(self, kind: str, address: int, hook: Callable) -> None:
        if (kind, address) not in self.installed:
            self.installed.add((kind, address))
            self.ql.hook_address(hook, address)

    def __call(self, name: str):
        def hook(ql: Qiling) -> None:
            ql.os.user_defined_api[QL_INTERCEPT.CALL][name](ql, ql.arch.regs.arch_pc, name)

        return hook

    def __emulate(self, name: str):
        def hook(ql: Qiling) -> None:
            self.emulations[name](ql, ql.arch.regs.arch_pc, name)

        return hook

    def __enter(self, name: str):
        def hook(ql: Qiling) -> None:
            ql.os.user_defined_api[QL_INTERCEPT.ENTER][name](ql, ql.arch.regs.arch_pc, {})

        return hook

    def __exit(self, name: str):
        def hook(ql: Qiling) -> None:
            address = ql.arch.regs.arch_pc
            retaddr = ql.mem.read_ptr(ql.arch.regs.rsp, 8)

            def on_return(ql: Qiling) -> None:
                handle.remove()

                override = ql.os.user_defined_api[QL_INTERCEPT.EXIT][name](ql, address, {}, ql.arch.regs.rax)

                if override is not None:
                    ql.arch.regs.rax = override

            handle = ql.hook_address(on_return, retaddr)

        return hook
