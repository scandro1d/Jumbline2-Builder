#pragma once
#include <jni.h>
#include "cpu.h"

uint32_t jni_local(CPU *c, jobject o);
jobject jni_host(CPU *c, uint32_t g);
CPU *jni_enter(JNIEnv *env, int *mark);
void jni_leave(CPU *c, int mark);
uint32_t rt_guest_vm(void);
