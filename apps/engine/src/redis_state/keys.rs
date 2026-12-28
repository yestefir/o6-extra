use super::*;

impl Store {
    /// Device scores are observational only. Use Redis time and one atomic script
    /// so replicas and retries cannot award the same daily signal twice.
    pub async fn device_score_with_context(
        &self,
        device: &str,
        operation: &str,
        epoch: &str,
        account: &str,
        context: Option<&CallContext>,
    ) -> Result<String, Error> {
        if !matches!(operation, "proof" | "link" | "read" | "forget") {
            return Err(Error::Invalid("invalid device score operation"));
        }
        let device = self.key(device)?;
        let score = format!("{}:score", device);
        let epoch = if operation == "read" {
            self.key(epoch)?
        } else {
            device.clone()
        };
        let script = Script::new(
            r#"
            local op = ARGV[1]
            if op == 'forget' then
                redis.call('DEL', KEYS[1], KEYS[2]); return 'forgotten'
            end
            local device = redis.call('GET', KEYS[1])
            local ttl = redis.call('PTTL', KEYS[1])
            if not device or ttl <= 0 then return 'missing' end
            if op == 'read' then
                local owner, generation = string.match(device, '^m1:([0-9a-f]+):([0-9a-f]+)$')
                if owner ~= ARGV[2] or not generation or redis.call('GET', KEYS[3]) ~= generation then
                    return 'unlinked'
                end
                return redis.call('GET', KEYS[2]) or 'missing'
            end
            if device ~= 'v1' and not string.match(device, '^m1:[0-9a-f]+:[0-9a-f]+$') then
                return redis.error_reply('invalid device record')
            end
            local raw = redis.call('GET', KEYS[2])
            local state
            if raw then
                local ok, value = pcall(cjson.decode, raw)
                if not ok or type(value) ~= 'table' or value.version ~= 1 or type(value.score) ~= 'number' or type(value.history) ~= 'table' then
                    return redis.error_reply('invalid score record')
                end
                state = value
            else
                state = {version=1, score=20, history={{reason='initial', delta=20, score=20}}}
            end
            local now = tonumber(redis.call('TIME')[1])
            local day = math.floor(now / 86400)
            local field = op .. '_day'
            if state[field] ~= day then
                local amount = op == 'proof' and 10 or 15
                local previous = state.score
                state.score = math.min(100, math.max(0, previous + amount))
                state[field] = day
                table.insert(state.history, {reason=op, delta=state.score-previous, score=state.score, at=now})
                if #state.history > 16 then table.remove(state.history, 1) end
            end
            local result = cjson.encode(state)
            redis.call('SET', KEYS[2], result, 'PX', ttl)
            return result
        "#,
        );
        let mut call = script.prepare_invoke();
        call.key(device)
            .key(score)
            .key(epoch)
            .arg(operation)
            .arg(account);
        self.invoke_with_context(&call, context).await
    }
    /// Atomically associate a device with a pseudonymous account without
    /// extending the device's lifetime; account epochs support bulk revocation.
    pub async fn device_member_with_context(
        &self,
        device: &str,
        epoch_key: &str,
        account: &str,
        operation: &str,
        generation: &str,
        context: Option<&CallContext>,
    ) -> Result<String, Error> {
        if account.len() != 64
            || !account
                .bytes()
                .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
            || !matches!(operation, "link" | "unlink" | "status" | "revoke_all")
            || generation.len() != 32
            || !generation
                .bytes()
                .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
        {
            return Err(Error::Invalid("invalid device member operation"));
        }
        let device = self.key(device)?;
        let epoch_key = self.key(epoch_key)?;
        if device == epoch_key {
            return Err(Error::Invalid("invalid device member keys"));
        }
        let script = Script::new(
            r#"
            local ttl = 2592000000
            local op, account, new_generation = ARGV[1], ARGV[2], ARGV[3]
            if op == 'revoke_all' then
                redis.call('SET', KEYS[2], new_generation, 'PX', ttl)
                return 'revoked'
            end
            local device = redis.call('GET', KEYS[1])
            if not device or redis.call('PTTL', KEYS[1]) <= 0 then return 'missing' end
            local owner, generation = string.match(device, '^m1:([0-9a-f]+):([0-9a-f]+)$')
            if device ~= 'v1' and not owner then return 'invalid' end
            if op == 'status' then
                if owner ~= account then return 'unlinked' end
                local current = redis.call('GET', KEYS[2])
                return current and generation == current and 'linked' or 'unlinked'
            end
            if op == 'unlink' then
                if not owner then return 'unlinked' end
                if owner ~= account then return 'conflict' end
                redis.call('SET', KEYS[1], 'v1', 'KEEPTTL')
                return 'unlinked'
            end
            if owner and owner ~= account then return 'conflict' end
            local epoch = redis.call('GET', KEYS[2])
            if not epoch then redis.call('SET', KEYS[2], new_generation, 'PX', ttl); epoch = new_generation
            else redis.call('PEXPIRE', KEYS[2], ttl) end
            redis.call('SET', KEYS[1], 'm1:' .. account .. ':' .. epoch, 'KEEPTTL')
            return 'linked'
        "#,
        );
        let mut call = script.prepare_invoke();
        call.key(device)
            .key(epoch_key)
            .arg(operation)
            .arg(account)
            .arg(generation);
        self.invoke_with_context(&call, context).await
    }
    /// Read a page from a time range. Missing records or cursors are errors so
    /// callers cannot mistake an incomplete cohort for a total.
    pub async fn indexed_values_with_context(
        &self,
        index: &str,
        from_ms: i64,
        until_ms: i64,
        cursor: &str,
        context: Option<&CallContext>,
    ) -> Result<(String, Vec<String>), Error> {
        if from_ms < 0 || until_ms < from_ms {
            return Err(Error::Invalid("invalid indexed range"));
        }
        let index = self.key(index)?;
        let script = Script::new(
            r#"
            local keys
            if ARGV[3] == '' then
              keys = redis.call('ZRANGEBYSCORE', KEYS[1], ARGV[1], ARGV[2], 'LIMIT', 0, 512)
            else
              local rank = redis.call('ZRANK', KEYS[1], ARGV[3])
              if not rank then return redis.error_reply('measurement cursor missing') end
              local candidates = redis.call('ZRANGE', KEYS[1], rank + 1, rank + 512, 'WITHSCORES')
              keys = {}
              for i = 1, #candidates, 2 do
                if tonumber(candidates[i+1]) > tonumber(ARGV[2]) then break end
                keys[#keys+1] = candidates[i]
              end
            end
            local values = {}
            values[1] = #keys > 0 and keys[#keys] or ''
            for _, key in ipairs(keys) do
              local value = redis.call('GET', key)
              if not value then return redis.error_reply('measurement indexed value missing') end
              values[#values+1] = value
            end
            return values
        "#,
        );
        let mut call = script.prepare_invoke();
        call.key(index).arg(from_ms).arg(until_ms).arg(cursor);
        let mut result: Vec<String> = self.invoke_with_context(&call, context).await?;
        if result.is_empty() {
            return Err(Error::Invalid("invalid indexed response"));
        }
        let next = result.remove(0);
        Ok((next, result))
    }
    /// Atomically create a value and add its key to a time index. Repeated
    /// creation does not extend either retention period or overwrite a value.
    pub async fn indexed_create_with_context(
        &self,
        key: &str,
        index: &str,
        value: &str,
        issued_ms: i64,
        ttl: Duration,
        context: Option<&CallContext>,
    ) -> Result<bool, Error> {
        self.indexed_create_registered_with_context(
            key, index, value, issued_ms, ttl, None, context,
        )
        .await
    }

    pub async fn indexed_create_registered_with_context(
        &self,
        key: &str,
        index: &str,
        value: &str,
        issued_ms: i64,
        ttl: Duration,
        registry: Option<(&str, &str)>,
        context: Option<&CallContext>,
    ) -> Result<bool, Error> {
        let key = self.key(key)?;
        let index = self.key(index)?;
        if key == index || issued_ms < 0 {
            return Err(Error::Invalid("invalid indexed Redis value"));
        }
        validate_value(value)?;
        let ttl = ttl_ms(ttl)?;
        let (registry_key, site) = match registry {
            Some((registry, site)) if !site.is_empty() && site.len() <= 128 => {
                (self.key(registry)?, site)
            }
            Some(_) => return Err(Error::Invalid("invalid indexed registry")),
            None => (index.clone(), ""),
        };
        if !site.is_empty() && (registry_key == index || registry_key == key) {
            return Err(Error::Invalid("invalid indexed registry"));
        }
        let script = Script::new(
            r#"
            if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
            if ARGV[4] ~= '' then
              local kind = redis.call('TYPE', KEYS[3]).ok
              if kind ~= 'none' and kind ~= 'zset' then return redis.error_reply('invalid registry type') end
            end
            redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2])
            local indexed = redis.pcall('ZADD', KEYS[2], ARGV[3], KEYS[1])
            if type(indexed) == 'table' and indexed.err then
                redis.call('DEL', KEYS[1])
                return indexed
            end
            if ARGV[4] ~= '' then
              local registered = redis.pcall('ZADD', KEYS[3], 'NX', 0, ARGV[4])
              if type(registered) == 'table' and registered.err then
                redis.call('ZREM', KEYS[2], KEYS[1])
                redis.call('DEL', KEYS[1])
                return registered
              end
              local remaining = redis.call('PTTL', KEYS[3])
              if remaining < tonumber(ARGV[2]) then redis.call('PEXPIRE', KEYS[3], ARGV[2]) end
            end
            local current = redis.call('PTTL', KEYS[2])
            if current < tonumber(ARGV[2]) then redis.call('PEXPIRE', KEYS[2], ARGV[2]) end
            return 1
        "#,
        );
        let mut call = script.prepare_invoke();
        call.key(key)
            .key(index)
            .key(registry_key)
            .arg(value)
            .arg(ttl)
            .arg(issued_ms)
            .arg(site);
        self.invoke_with_context(&call, context).await
    }

    /// Page a lexicographically ordered, shared site registry.
    pub async fn registry_page_with_context(
        &self,
        registry: &str,
        cursor: &str,
        context: Option<&CallContext>,
    ) -> Result<Vec<String>, Error> {
        if cursor.len() > 128 {
            return Err(Error::Invalid("invalid registry cursor"));
        }
        let lower = if cursor.is_empty() {
            "-".to_owned()
        } else {
            format!("({cursor}")
        };
        self.query_with_context(
            redis::cmd("ZRANGEBYLEX")
                .arg(self.key(registry)?)
                .arg(lower)
                .arg("+")
                .arg("LIMIT")
                .arg(0)
                .arg(512),
            context,
        )
        .await
    }
    pub async fn get(&self, key: &str) -> Result<Option<String>, Error> {
        self.get_inner(key, None).await
    }

    pub async fn get_with_context(
        &self,
        key: &str,
        context: &CallContext,
    ) -> Result<Option<String>, Error> {
        self.get_inner(key, Some(context)).await
    }

    pub(super) async fn get_inner(
        &self,
        key: &str,
        context: Option<&CallContext>,
    ) -> Result<Option<String>, Error> {
        let value: Option<Vec<u8>> = self
            .query_with_context(&redis::cmd("GET").arg(self.key(key)?), context)
            .await?;
        Ok(value.map(|value| String::from_utf8_lossy(&value).into_owned()))
    }

    pub async fn set(&self, key: &str, value: &str, ttl: Duration) -> Result<(), Error> {
        self.set_inner(key, value, ttl, None).await
    }

    pub async fn set_if_absent(
        &self,
        key: &str,
        value: &str,
        ttl: Duration,
    ) -> Result<bool, Error> {
        let key = self.key(key)?;
        let ttl = ttl_ms(ttl)?;
        validate_value(value)?;
        let result: Option<String> = self
            .query_with_context(
                &redis::cmd("SET")
                    .arg(key)
                    .arg(value)
                    .arg("PX")
                    .arg(ttl)
                    .arg("NX"),
                None,
            )
            .await?;
        Ok(result.is_some())
    }

    pub async fn set_with_context(
        &self,
        key: &str,
        value: &str,
        ttl: Duration,
        context: &CallContext,
    ) -> Result<(), Error> {
        self.set_inner(key, value, ttl, Some(context)).await
    }

    pub(super) async fn set_inner(
        &self,
        key: &str,
        value: &str,
        ttl: Duration,
        context: Option<&CallContext>,
    ) -> Result<(), Error> {
        let key = self.key(key)?;
        let ttl = ttl_ms(ttl)?;
        validate_value(value)?;
        self.query_with_context(
            &redis::cmd("SET").arg(key).arg(value).arg("PX").arg(ttl),
            context,
        )
        .await
    }

    pub async fn delete(&self, key: &str) -> Result<(), Error> {
        self.delete_inner(key, None).await
    }

    pub async fn delete_with_context(&self, key: &str, context: &CallContext) -> Result<(), Error> {
        self.delete_inner(key, Some(context)).await
    }

    pub(super) async fn delete_inner(
        &self,
        key: &str,
        context: Option<&CallContext>,
    ) -> Result<(), Error> {
        let _: u64 = self
            .query_with_context(&redis::cmd("DEL").arg(self.key(key)?), context)
            .await?;
        Ok(())
    }

    pub async fn increment(&self, key: &str, delta: i64, ttl: Duration) -> Result<i64, Error> {
        self.increment_inner(key, delta, ttl, None).await
    }

    pub async fn increment_with_context(
        &self,
        key: &str,
        delta: i64,
        ttl: Duration,
        context: &CallContext,
    ) -> Result<i64, Error> {
        self.increment_inner(key, delta, ttl, Some(context)).await
    }

    pub(super) async fn increment_inner(
        &self,
        key: &str,
        delta: i64,
        ttl: Duration,
        context: Option<&CallContext>,
    ) -> Result<i64, Error> {
        let key = self.key(key)?;
        let ttl = ttl_ms(ttl)?;
        if !(0..=1_000_000).contains(&delta) {
            return Err(Error::Invalid("Redis counter delta must be 0..1000000"));
        }
        let mut call = self.state.increment.prepare_invoke();
        call.key(key).arg(delta).arg(ttl);
        self.invoke_with_context(&call, context).await
    }

    pub async fn compare_and_swap(
        &self,
        key: &str,
        expected: Option<&str>,
        value: &str,
        ttl: Duration,
    ) -> Result<bool, Error> {
        self.compare_and_swap_inner(key, expected, value, ttl, None)
            .await
    }

    pub async fn compare_and_swap_with_context(
        &self,
        key: &str,
        expected: Option<&str>,
        value: &str,
        ttl: Duration,
        context: &CallContext,
    ) -> Result<bool, Error> {
        self.compare_and_swap_inner(key, expected, value, ttl, Some(context))
            .await
    }

    pub(super) async fn compare_and_swap_inner(
        &self,
        key: &str,
        expected: Option<&str>,
        value: &str,
        ttl: Duration,
        context: Option<&CallContext>,
    ) -> Result<bool, Error> {
        let key = self.key(key)?;
        let ttl = ttl_ms(ttl)?;
        validate_value(value)?;
        let mut call = self.state.compare_set.prepare_invoke();
        call.key(key)
            .arg(if expected.is_some() {
                "present"
            } else {
                "missing"
            })
            .arg(expected.unwrap_or_default())
            .arg(value)
            .arg(ttl);
        self.invoke_with_context(&call, context).await
    }

    pub(super) fn key(&self, key: &str) -> Result<String, Error> {
        if key.is_empty() || key.len() > 1024 || key.contains(['\r', '\n', '\0']) {
            return Err(Error::Invalid("invalid Redis state key"));
        }
        Ok(format!("{}{key}", self.state.namespace))
    }
}
